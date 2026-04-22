"""Async subprocess runner — executes a tool described by its descriptor."""
import asyncio
import json
import logging
import os
import tempfile
import uuid
from pathlib import Path

import httpx

from sqlalchemy.ext.asyncio import AsyncSession

from .repositories import complete_tool_execution

logger = logging.getLogger(__name__)


def _apply_input_transform(targets: list[str], transform: str | None) -> list[str]:
    """Apply a named transform to target values before passing to tool."""
    if transform == "url_to_host":
        result = []
        for t in targets:
            # Strip scheme and path — keep only hostname[:port]
            if "://" in t:
                t = t.split("://", 1)[1]
            t = t.split("/")[0]  # remove path
            if t:
                result.append(t)
        return result
    return targets


async def run_tool(
    descriptor: dict,
    targets: list[str],
    scan_run_id: uuid.UUID,
    execution_id: uuid.UUID,
    session: AsyncSession,
    mode: str = "full",
) -> list[str]:
    exec_type = descriptor.get("execution", {}).get("type")
    if exec_type == "http_api":
        return await _run_http_api_tool(descriptor, targets, mode)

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
    input_transform = exec_cfg.get("input_transform")
    targets = _apply_input_transform(targets, input_transform)

    # Build env overrides from descriptor's env_vars spec
    env_overrides: dict[str, str] = {}
    skip_tool = False
    for ev in exec_cfg.get("env_vars", []):
        val = os.environ.get(ev["name"])
        if val:
            env_overrides[ev["name"]] = val
        elif not ev.get("optional", True):
            logger.warning(
                "Required env var %s missing — skipping tool %s", ev["name"], tool_name
            )
            skip_tool = True
            break

    if skip_tool:
        return ["SKIP_NO_APIKEY"]

    proc_env = {**os.environ, **env_overrides}

    if not batch_input:
        # Per-target mode: run once per target with {{target}} substitution
        all_lines: list[str] = []
        for target in targets:
            lines = await _run_tier1_single(
                tool_name, profile, timeout, on_nonzero, session, execution_id, target,
                proc_env=proc_env,
            )
            all_lines.extend(lines)
        return all_lines

    safe_targets = [t.replace("\n", "").replace("\r", "").strip() for t in targets if t.strip()]
    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
        tf.write("\n".join(safe_targets))
        targets_file = tf.name

    args = [a.replace("{{targets_file}}", targets_file) for a in profile["args"]]
    executable = exec_cfg.get("executable", tool_name)
    cmd = [executable] + args

    logger.info("Running %s: %s", tool_name, " ".join(cmd))

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=proc_env,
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
    proc_env: dict[str, str] | None = None,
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
    executable = profile.get("executable", tool_name)
    cmd = [executable] + args
    logger.info("Running %s (per-target): %s", tool_name, " ".join(cmd))

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=proc_env if proc_env is not None else {**os.environ},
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
    import shutil
    run_id_short = str(execution_id)[:8]
    subdir = f"t2_{tool_name}_{run_id_short}"
    work_dir = Path("/exports") / subdir
    exports_volume = os.environ.get("EXPORTS_VOLUME", "code_exports")

    # Build env overrides from descriptor's env_vars spec
    env_overrides: dict[str, str] = {}
    skip_tool = False
    for ev in exec_cfg.get("env_vars", []):
        val = os.environ.get(ev["name"])
        if val:
            env_overrides[ev["name"]] = val
        elif not ev.get("optional", True):
            logger.warning(
                "Required env var %s missing — skipping tool %s", ev["name"], tool_name
            )
            skip_tool = True
            break

    if skip_tool:
        return ["SKIP_NO_APIKEY"]

    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        targets_file = work_dir / "targets.txt"
        targets_file.write_text("\n".join(targets))
        output_file = work_dir / "output.jsonl"

        args = [
            a.replace("{{targets_file}}", f"/exports/{subdir}/targets.txt")
             .replace("{{output_file}}", f"/exports/{subdir}/output.jsonl")
            for a in profile["args"]
        ]

        # Build docker -e flags for env overrides
        docker_env_flags: list[str] = []
        for key, val in env_overrides.items():
            docker_env_flags.extend(["-e", f"{key}={val}"])

        cmd = [
            "docker", "run", "--rm",
            "--volume", f"{exports_volume}:/exports",
        ] + docker_env_flags + [image] + args

        logger.info("Running T2 %s via docker: %s", tool_name, " ".join(cmd))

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


def _extract_data_path(data: object, path: str) -> object:
    """Navigate dot-notation path to extract nested data (e.g. 'data.results')."""
    for key in path.split("."):
        if isinstance(data, dict):
            data = data.get(key)
        else:
            return None
        if data is None:
            return None
    return data


async def _run_http_api_tool(
    descriptor: dict,
    targets: list[str],
    mode: str,
) -> list[str]:
    """Execute a tool whose execution.type is 'http_api'.

    Makes HTTP requests (one per target per endpoint), handles rate limiting
    and 429 retries, writes results as JSONL to a temp file, and returns the
    list of JSONL lines (same return contract as T1/T2 executors).
    """
    tool_name = descriptor["name"]
    exec_cfg = descriptor["execution"]

    base_url = exec_cfg.get("base_url", "").rstrip("/")
    endpoints: list[dict] = exec_cfg.get("endpoints", [{"path": "", "params": {}, "method": None}])
    default_method = exec_cfg.get("method", "GET").upper()
    rate_limit_rps: float = float(exec_cfg.get("rate_limit_rps", 1))
    output_format: str = exec_cfg.get("output_format", "json_object")
    data_path: str | None = exec_cfg.get("data_path")
    timeout_seconds: int = int(exec_cfg.get("timeout_seconds", 30))

    # Build request headers — inject API key if configured
    headers: dict[str, str] = {}
    api_key_header: str | None = exec_cfg.get("api_key_header")
    api_key_env: str | None = exec_cfg.get("api_key_env")
    if api_key_header and api_key_env:
        api_key_val = os.environ.get(api_key_env)
        if api_key_val:
            headers[api_key_header] = api_key_val

    sleep_between = 1.0 / rate_limit_rps if rate_limit_rps > 0 else 1.0

    all_lines: list[str] = []

    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        for target in targets:
            for endpoint in endpoints:
                path_template: str = endpoint.get("path", "")
                params_template: dict = endpoint.get("params", {})
                method: str = (endpoint.get("method") or default_method).upper()

                # Substitute {target} in path and param values
                path = path_template.replace("{target}", target)
                params = {
                    k: v.replace("{target}", target) if isinstance(v, str) else v
                    for k, v in params_template.items()
                }
                url = f"{base_url}{path}"

                retries = 0
                backoff_delays = [0.5, 1.0, 2.0]
                while True:
                    try:
                        if method == "GET":
                            response = await client.get(url, params=params, headers=headers)
                        else:
                            response = await client.request(
                                method, url, params=params, headers=headers
                            )
                    except httpx.RequestError as exc:
                        logger.warning(
                            "http_api tool %s request error for %s: %s", tool_name, url, exc
                        )
                        break

                    if response.status_code == 429 and retries < len(backoff_delays):
                        delay = backoff_delays[retries]
                        logger.warning(
                            "http_api tool %s got 429 for %s — retry %d after %.1fs",
                            tool_name, url, retries + 1, delay,
                        )
                        await asyncio.sleep(delay)
                        retries += 1
                        continue

                    if response.status_code != 200:
                        logger.warning(
                            "http_api tool %s got HTTP %d for %s — skipping target",
                            tool_name, response.status_code, url,
                        )
                        break

                    try:
                        body = response.json()
                    except Exception as exc:
                        logger.warning(
                            "http_api tool %s failed to parse JSON from %s: %s",
                            tool_name, url, exc,
                        )
                        break

                    # Extract array via data_path if specified
                    if data_path:
                        extracted = _extract_data_path(body, data_path)
                        items = extracted if isinstance(extracted, list) else ([extracted] if extracted is not None else [])
                    elif isinstance(body, list):
                        items = body
                    else:
                        items = [body]

                    for item in items:
                        all_lines.append(json.dumps(item))

                    break  # success — exit retry loop

                # Rate limiting: sleep between requests
                await asyncio.sleep(sleep_between)

    logger.info("http_api tool %s: %d result lines across %d target(s)", tool_name, len(all_lines), len(targets))
    return all_lines
