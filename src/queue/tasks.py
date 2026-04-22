"""ARQ worker task definitions for ASM scan jobs."""
import logging
import os
import uuid
from datetime import datetime, timezone

from arq.connections import RedisSettings

from ..database import AsyncSessionLocal
from .. import engine
from ..engine import run_scan
from ..repositories import update_scan_run_status

# Enable per-tool DB sessions for parallel execution (ARCH-6)
engine.async_session_factory = AsyncSessionLocal

logger = logging.getLogger(__name__)

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


async def run_scan_task(
    ctx: dict,
    scan_run_id_str: str,
    targets: list[str],
    mode: str,
    stages: list[str] | None,
    tools_filter: list[str] | None,
    org_id_str: str,
) -> dict:
    """
    ARQ worker function: executes a scan for the given scan_run_id.

    Receives a pre-created scan_run_id from the API, delegates to run_scan()
    which uses that existing ID instead of creating a new one.
    """
    scan_run_id = uuid.UUID(scan_run_id_str)
    org_id = uuid.UUID(org_id_str)
    logger.info("Worker picked up scan job scan_run_id=%s org_id=%s", scan_run_id, org_id)

    async with AsyncSessionLocal() as session:
        try:
            result = await run_scan(
                targets,
                org_id,
                mode=mode,
                session=session,
                stages=stages,
                tools_filter=tools_filter,
                existing_scan_run_id=scan_run_id,
            )
            logger.info("Scan job completed scan_run_id=%s", scan_run_id)
            return result
        except Exception as exc:
            logger.error("Scan task %s failed: %s", scan_run_id, exc)
            try:
                async with AsyncSessionLocal() as err_session:
                    await update_scan_run_status(err_session, scan_run_id, org_id, "failed", finished_at=_utcnow())
            except Exception as status_exc:
                logger.error("Failed to mark scan %s as failed: %s", scan_run_id, status_exc)
            raise


async def on_job_abort(ctx):
    # ARQ calls this when a job is aborted/timed-out
    job_id = ctx.get("job_id")
    logger.warning("Job aborted: %s", job_id)


class WorkerSettings:
    """ARQ WorkerSettings — runs 4 concurrent scan workers."""

    functions = [run_scan_task]
    redis_settings = RedisSettings.from_dsn(REDIS_URL)
    max_jobs = 4
    job_timeout = 86400   # 24h max per scan job (nuclei full scans can run hours)
    on_job_abort = on_job_abort
