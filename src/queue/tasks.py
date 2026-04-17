"""ARQ worker task definitions for ASM scan jobs."""
import logging
import os
import uuid

from arq.connections import RedisSettings

from ..database import AsyncSessionLocal
from ..engine import run_scan
from ..repositories import update_scan_run_status

logger = logging.getLogger(__name__)

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")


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
            logger.error("Scan job failed scan_run_id=%s: %s", scan_run_id, exc)
            try:
                from datetime import datetime, timezone
                await update_scan_run_status(
                    session,
                    scan_run_id,
                    org_id,
                    "failed",
                    finished_at=datetime.now(timezone.utc),
                )
            except Exception as update_exc:
                logger.error(
                    "Failed to mark scan_run %s as failed: %s", scan_run_id, update_exc
                )
            raise


class WorkerSettings:
    """ARQ WorkerSettings — runs 4 concurrent scan workers."""

    functions = [run_scan_task]
    redis_settings = RedisSettings.from_dsn(REDIS_URL)
    max_jobs = 4
    job_timeout = 86400   # 24h max per scan job (nuclei full scans can run hours)
