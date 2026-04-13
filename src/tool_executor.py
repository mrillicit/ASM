"""Async subprocess runner — executes a tool described by its descriptor."""
import asyncio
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
    tool_name = descriptor["name"]
    exec_cfg = descriptor["execution"]
    profile = exec_cfg["mode_profiles"].get(mode, exec_cfg["mode_profiles"]["full"])
    timeout = exec_cfg.get("timeout_seconds", 3600)
    on_nonzero = descriptor.get("error_handling", {}).get("on_nonzero_exit", "skip")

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
