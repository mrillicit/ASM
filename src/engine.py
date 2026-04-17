"""M6: Stage-gated scan engine with stage/tool filters and multi-target support."""
import logging
import uuid
from datetime import datetime, timezone

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .models import ScanTarget, ToolExecution
from .normalizer import normalize_output
from .repositories import (
    add_scan_target, complete_tool_execution, create_scan_run,
    create_tool_execution, sync_tool_registry, update_scan_run_status, upsert_asset,
)
from .stage_gate import (
    STAGE_ORDER, collect_assets_for_stage, group_tools_by_stage,
    register_discovered_assets,
)
from .tool_executor import run_tool
from .tool_loader import load_tools

logger = logging.getLogger(__name__)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


async def _has_prior_discovery(session: AsyncSession, scan_run_id) -> bool:
    """Return True if this scan run already has non-seed assets registered."""
    result = await session.execute(
        select(ScanTarget).where(
            ScanTarget.scan_run_id == scan_run_id,
            ScanTarget.origin == "discovered",
        ).limit(1)
    )
    return result.scalar_one_or_none() is not None


def _chunk_targets(targets: list, chunk_size: int) -> list[list]:
    """Split targets into chunks of at most chunk_size."""
    if chunk_size <= 0:
        return [targets]
    return [targets[i:i + chunk_size] for i in range(0, len(targets), chunk_size)]


async def _run_stage(
    stage: str,
    tools: list[dict],
    scan_run_id,
    org_id: uuid.UUID,
    mode: str,
    session: AsyncSession,
) -> int:
    """Run all tools in a single stage. Returns total findings from this stage."""
    targets = await collect_assets_for_stage(session, scan_run_id, org_id, stage)

    if not targets:
        logger.info("Stage [%s]: no targets — skipping", stage)
        return 0

    logger.info("Stage [%s]: %d target(s), %d tool(s)", stage, len(targets), len(tools))
    stage_findings = 0

    for descriptor in tools:
        tool_name = descriptor["name"]
        tier = descriptor.get("tier", 1)
        exec_cfg = descriptor.get("execution", {})
        chunk_size = int(exec_cfg.get("chunk_size", 200))
        chunks = _chunk_targets(targets, chunk_size)

        execution = await create_tool_execution(
            session, scan_run_id, tool_name, stage, tier=tier,
            chunk_total=len(chunks),
        )
        await session.execute(
            update(ToolExecution)
            .where(ToolExecution.id == execution.id)
            .values(status="running", started_at=_utcnow())
        )
        await session.commit()

        try:
            all_raw_lines: list[str] = []
            for chunk_idx, chunk in enumerate(chunks):
                if len(chunks) > 1:
                    logger.info(
                        "Stage [%s] tool [%s]: chunk %d/%d (%d targets)",
                        stage, tool_name, chunk_idx + 1, len(chunks), len(chunk),
                    )
                raw_lines = await run_tool(descriptor, chunk, scan_run_id, execution.id, session, mode)

                if raw_lines == ["SKIP_NO_APIKEY"]:
                    logger.info("Skipping %s — optional API key not set", tool_name)
                    await complete_tool_execution(session, execution.id, status="skipped", error_msg="API key not configured")
                    break
                all_raw_lines.extend(raw_lines)
            else:
                count = await normalize_output(all_raw_lines, descriptor, scan_run_id, session, org_id=org_id)
                stage_findings += count
                await complete_tool_execution(session, execution.id, "completed", raw_output=all_raw_lines)
                logger.info("Stage [%s] tool [%s]: %d findings (%d chunk(s))", stage, tool_name, count, len(chunks))
                continue

            # SKIP_NO_APIKEY path reaches here
        except Exception as exc:
            logger.error("Stage [%s] tool [%s] failed: %s", stage, tool_name, exc)
            await complete_tool_execution(session, execution.id, "errored", error_msg=str(exc))

    await register_discovered_assets(session, scan_run_id, org_id, stage)
    return stage_findings


async def run_scan(
    targets: list[str],
    org_id: uuid.UUID,
    mode: str = "full",
    session: AsyncSession = None,
    stages: list[str] | None = None,
    tools_filter: list[str] | None = None,
    existing_scan_run_id=None,
) -> dict:
    """
    Run a scan against one or more targets.

    Args:
        targets:               One or more seed domains/IPs.
        org_id:                Organization UUID — all assets/findings are scoped to this org.
        mode:                  'full' or 'quick'.
        session:               Async DB session.
        stages:                Optional list of stages to run (e.g. ['discovery']).
                               Defaults to all stages.
        tools_filter:          Optional list of tool names to run. Others are skipped.
        existing_scan_run_id:  If provided, use this pre-created scan_run UUID instead
                               of creating a new one (used by the ARQ worker).
    """
    if not targets:
        raise ValueError("targets list must not be empty")

    # Validate stage names
    if stages:
        invalid = [s for s in stages if s not in STAGE_ORDER]
        if invalid:
            raise ValueError(f"Unknown stage(s): {invalid}. Valid: {STAGE_ORDER}")

    active_stages = stages if stages else STAGE_ORDER

    all_tools = [t for t in load_tools() if t.get("enabled", True)]

    # Apply tool name filter
    if tools_filter:
        all_tools = [t for t in all_tools if t["name"] in tools_filter]

    await sync_tool_registry(session, all_tools)

    if existing_scan_run_id is not None:
        # Reuse the pre-created scan_run from the API response
        from .models import ScanRun
        from sqlalchemy import select as _select
        result = await session.execute(
            _select(ScanRun)
            .where(ScanRun.id == existing_scan_run_id)
            .where(ScanRun.org_id == org_id)
        )
        scan_run = result.scalar_one()
    else:
        scan_run = await create_scan_run(session, org_id=org_id, mode=mode, config={
            "stages": active_stages,
            "tools_filter": tools_filter or [],
        })
    await update_scan_run_status(session, scan_run.id, org_id, "running", started_at=_utcnow())
    logger.info(
        "Scan run %s started (mode=%s, targets=%d, stages=%s)",
        scan_run.id, mode, len(targets), active_stages,
    )

    # Register all seed targets (multi-target support)
    for target in targets:
        asset_type = "url" if target.startswith(("http://", "https://")) else "domain"
        asset = await upsert_asset(session, org_id, asset_type, target)
        await add_scan_target(session, scan_run.id, asset.id, origin="seed")

    warnings: list[str] = []

    # Warn if vuln_scan is requested but discovery hasn't run in this scan
    if "vuln_scan" in active_stages and "discovery" not in active_stages:
        has_prior = await _has_prior_discovery(session, scan_run.id)
        if not has_prior:
            msg = (
                "vuln_scan stage requested but no discovery data exists for this scan. "
                "Run discovery first or pre-seed assets via POST /assets."
            )
            warnings.append(msg)
            logger.warning("Scan %s: %s", scan_run.id, msg)

    by_stage = group_tools_by_stage(all_tools)
    total_findings = 0
    stage_results: dict[str, int] = {}

    for stage in STAGE_ORDER:
        if stage not in active_stages:
            logger.info("Stage [%s]: filtered out — skipping", stage)
            continue

        stage_tools = by_stage.get(stage, [])
        if not stage_tools:
            logger.info("Stage [%s]: no tools configured — skipping", stage)
            continue

        count = await _run_stage(stage, stage_tools, scan_run.id, org_id, mode, session)
        stage_results[stage] = count
        total_findings += count

    await update_scan_run_status(session, scan_run.id, org_id, "completed", finished_at=_utcnow())
    logger.info(
        "Scan run %s done — %d total findings %s",
        scan_run.id, total_findings,
        {s: c for s, c in stage_results.items() if c > 0},
    )

    return {
        "scan_run_id": str(scan_run.id),
        "status": "completed",
        "mode": mode,
        "targets": targets,
        "total_findings": total_findings,
        "stage_results": stage_results,
        "warnings": warnings,
    }
