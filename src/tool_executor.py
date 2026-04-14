"""Async subprocess runner — executes a tool described by its descriptor."""
import asyncio
import json
import logging
import tempfile
import uuid
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from .repositories import complete_tool_execution

logger = logging.getLogger(__name__)


async def run_tool(
    descriptor: dict,
    targets: list[str],
    scan_run_id: uuid.UUID,
    execution_id: uuid.UUID,
    session: AsyncSession,
    mode: str = "full",
) -> list[str]:
    tier = descriptor.get("tier", 1)
    if tier == 2:
        return await _run_tier2(descriptor, targets, scan_run_id, execution_id, session, mode)
    return await _run_tier1(descriptor, targets, scan_run_id, execution_id, session, mode)


async def _run_tier1(
    descriptor: dict,
    targets: list[str],
    scan_run_id: uuid.UUID,
    execution_id: uuid.UUID,
    session: AsyncSession,
    mode: str,
) -> list[str]:
    tool_name = descriptor["name"]
    exec_cfg = descriptor["execution"]
    profile = exec_cfg["mode_profiles"].get(mode, exec_cfg["mode_profiles"]["full"])
    timeout = exec_cfg.get("timeout_seconds", 3600)
    on_nonzero = descriptor.get("error_handling", {}).get("on_nonzero_exit", "skip")
    batch_input = exec_cfg.get("batch_input", True)

    if not batch_input:
        # Per-target mode: run once per target with {{target}} substitution
        all_lines: list[str] = []
        for target in targets:
            lines = await _run_tier1_single(
                tool_name, profile, timeout, on_nonzero, session, execution_id, target
            )
            all_lines.extend(lines)
        return all_lines

    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
        tf.write("\n".join(targets))
        targets_file = tf.name

    args = [a.replace("{{targets_file}}", targets_file) for a in profile["args"]]
    cmd = [tool_name] + args

    logger.info("Running %s: %s", tool_name, " ".join(cmd))

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            logger.warning("%s timed out after %ss", tool_name, timeout)
            if on_nonzero == "skip":
                await complete_tool_execution(session, execution_id, "skipped", error_msg="timeout")
                return []
            raise

        raw_lines = [l for l in stdout.decode().splitlines() if l.strip()]

        if proc.returncode != 0:
            logger.warning("%s exited %d: %s", tool_name, proc.returncode, stderr.decode()[:500])
            if on_nonzero == "skip":
                await complete_tool_execution(
                    session, execution_id, "skipped",
                    raw_output=raw_lines,
                    error_msg=f"exit code {proc.returncode}",
                )
                return raw_lines

        return raw_lines

    finally:
        Path(targets_file).unlink(missing_ok=True)


async def _run_tier1_single(
    tool_name: str,
    profile: dict,
    timeout: int,
    on_nonzero: str,
    session: AsyncSession,
    execution_id: uuid.UUID,
    target: str,
) -> list[str]:
    """Run a T1 tool once for a single target (batch_input: false).

    Supports {{target}} and {{output_file}} placeholders. When {{output_file}}
    is present in args the tool writes its output to a temp file instead of
    stdout — the file is read back and deleted afterward (same pattern as T2).
    """
    uses_output_file = any("{{output_file}}" in a for a in profile["args"])

    output_file: str | None = None
    if uses_output_file:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as tf:
            output_file = tf.name

    args = [
        a.replace("{{target}}", target)
         .replace("{{output_file}}", output_file or "")
        for a in profile["args"]
    ]
    cmd = [tool_name] + args
    logger.info("Running %s (per-target): %s", tool_name, " ".join(cmd))

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            logger.warning("%s timed out on %s after %ss", tool_name, target, timeout)
            return []

        if proc.returncode != 0:
            logger.warning("%s exited %d on %s: %s", tool_name, proc.returncode, target, stderr.decode()[:500])
            if on_nonzero == "skip" and not uses_output_file:
                return []

        if uses_output_file and output_file and Path(output_file).exists():
            raw_lines = [l for l in Path(output_file).read_text().splitlines() if l.strip()]
        else:
            raw_lines = [l for l in stdout.decode().splitlines() if l.strip()]

        return raw_lines

    finally:
        if output_file:
            Path(output_file).unlink(missing_ok=True)


async def _run_tier2(
    descriptor: dict,
    targets: list[str],
    scan_run_id: uuid.UUID,
    execution_id: uuid.UUID,
    session: AsyncSession,
    mode: str,
) -> list[str]:
    """Run a Tier-2 tool as an on-demand Docker container via the host Docker socket."""
    tool_name = descriptor["name"]
    exec_cfg = descriptor["execution"]
    image = exec_cfg.get("image", "")
    profile = exec_cfg["mode_profiles"].get(mode, exec_cfg["mode_profiles"]["full"])
    timeout = exec_cfg.get("timeout_seconds", 3600)
    on_nonzero = descriptor.get("error_handling", {}).get("on_nonzero_exit", "skip")

    if not image:
        logger.error("T2 tool %s missing execution.image", tool_name)
        await complete_tool_execution(session, execution_id, "errored", error_msg="missing image")
        return []

    # T2 tools use the shared exports named volume which is accessible both from
    # worker containers (/exports) and from the Docker host (mounted by name).
    # We write targets into /exports/t2_<id>/ and mount that subdirectory into
    # the T2 container via the same named volume + subpath trick.
    import os, shutil
    run_id_short = str(execution_id)[:8]
    subdir = f"t2_{tool_name}_{run_id_short}"
    work_dir = Path("/exports") / subdir
    work_dir.mkdir(parents=True, exist_ok=True)
    exports_volume = os.environ.get("EXPORTS_VOLUME", "code_exports")

    targets_file = work_dir / "targets.txt"
    targets_file.write_text("\n".join(targets))
    output_file = work_dir / "output.jsonl"

    args = [
        a.replace("{{targets_file}}", f"/exports/{subdir}/targets.txt")
         .replace("{{output_file}}", f"/exports/{subdir}/output.jsonl")
        for a in profile["args"]
    ]

    cmd = [
        "docker", "run", "--rm",
        "--volume", f"{exports_volume}:/exports",
        image,
    ] + args

    logger.info("Running T2 %s via docker: %s", tool_name, " ".join(cmd))

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            logger.warning("T2 %s timed out after %ss", tool_name, timeout)
            await complete_tool_execution(session, execution_id, "skipped", error_msg="timeout")
            return []

        if proc.returncode != 0:
            err = stderr.decode()[:500]
            logger.warning("T2 %s exited %d: %s", tool_name, proc.returncode, err)
            if on_nonzero == "skip":
                await complete_tool_execution(
                    session, execution_id, "skipped",
                    error_msg=f"exit code {proc.returncode}: {err}",
                )
                return []

        # Read output file written by the container
        if output_file.exists():
            raw_lines = [l for l in output_file.read_text().splitlines() if l.strip()]
        else:
            raw_lines = [l for l in stdout.decode().splitlines() if l.strip()]

        logger.info("T2 %s: %d output lines", tool_name, len(raw_lines))
        return raw_lines

    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
