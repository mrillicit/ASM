"""M6: Stage-gated scan engine with stage/tool filters and multi-target support."""
import asyncio
import logging
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Asset, Finding, ScanTarget, ToolExecution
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

# Session factory for per-tool sessions in concurrent execution.
# Set to a callable (e.g. AsyncSessionLocal) to give each tool its own session.
# When None, the caller-provided session is reused.
async_session_factory = None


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


@asynccontextmanager
async def _tool_session(fallback: AsyncSession):
    """Yield a per-tool DB session if the factory is available, otherwise reuse *fallback*.

    In production the factory creates an independent session per tool so
    concurrent writes don't conflict.  In tests (or when the DB module
    is unavailable) the caller's session is reused.
    """
    factory = async_session_factory
    if factory is not None:
        try:
            async with factory() as sess:
                yield sess
                return
        except Exception:
            # Factory failed (e.g. no DB in test env) — fall through to fallback.
            pass
    yield fallback


async def _run_single_tool(
    stage: str,
    descriptor: dict,
    scan_run_id,
    org_id: uuid.UUID,
    mode: str,
    session: AsyncSession,
    targets: list,
    ready_events: dict[str, asyncio.Event] | None = None,
) -> int:
    """Run one tool to completion. Returns the finding count (0 on skip/error)."""
    tool_name = descriptor["name"]

    # ---- honour depends_on ------------------------------------------------
    depends_on = descriptor.get("depends_on")
    if depends_on and ready_events and depends_on in ready_events:
        logger.info("Stage [%s] tool [%s]: waiting for dependency %s", stage, tool_name, depends_on)
        await ready_events[depends_on].wait()

    # ---- required_tech gate -----------------------------------------------
    gate = descriptor.get("gate", {})
    required_tech = gate.get("required_tech")
    if required_tech:
        consensus_needed = gate.get("required_tech_consensus", 1)
        if consensus_needed <= 1:
            # Backward-compatible: skip if no asset in this scan run has the tag
            tag_result = await session.execute(
                select(Asset.id)
                .join(ScanTarget, ScanTarget.asset_id == Asset.id)
                .where(ScanTarget.scan_run_id == scan_run_id)
                .where(Asset.org_id == org_id)
                .where(Asset.tags.contains([required_tech]))
                .limit(1)
            )
            if tag_result.scalar_one_or_none() is None:
                logger.info(
                    "Skipping %s — required_tech '%s' not detected",
                    tool_name, required_tech,
                )
                return 0
        else:
            # Count distinct tools that detected this tech across ALL assets in the scan
            count_result = await session.execute(
                select(func.count(func.distinct(Finding.tool_name)))
                .join(Asset, Asset.id == Finding.asset_id)
                .where(Finding.scan_run_id == scan_run_id)
                .where(Finding.org_id == org_id)
                .where(Asset.tags.contains([required_tech]))
            )
            detection_count = count_result.scalar() or 0
            if detection_count < consensus_needed:
                logger.info(
                    "Skipping %s — required_tech '%s' detected by %d tool(s), need %d",
                    tool_name, required_tech, detection_count, consensus_needed,
                )
                return 0

    tier = descriptor.get("tier", 1)
    exec_cfg = descriptor.get("execution", {})
    chunk_size = int(exec_cfg.get("chunk_size", 200))
    chunks = _chunk_targets(targets, chunk_size)

    async with _tool_session(session) as tool_session:
        execution = await create_tool_execution(
            tool_session, scan_run_id, tool_name, stage, tier=tier,
            chunk_total=len(chunks),
        )
        await tool_session.execute(
            update(ToolExecution)
            .where(ToolExecution.id == execution.id)
            .values(status="running", started_at=_utcnow())
        )
        await tool_session.commit()

        try:
            all_raw_lines: list[str] = []
            for chunk_idx, chunk in enumerate(chunks):
                if len(chunks) > 1:
                    logger.info(
                        "Stage [%s] tool [%s]: chunk %d/%d (%d targets)",
                        stage, tool_name, chunk_idx + 1, len(chunks), len(chunk),
                    )
                raw_lines = await run_tool(descriptor, chunk, scan_run_id, execution.id, tool_session, mode)

                if raw_lines == ["SKIP_NO_APIKEY"]:
                    logger.info("Skipping %s — optional API key not set", tool_name)
                    await complete_tool_execution(tool_session, execution.id, status="skipped", error_msg="API key not configured")
                    return 0
                all_raw_lines.extend(raw_lines)

            count = await normalize_output(all_raw_lines, descriptor, scan_run_id, tool_session, org_id=org_id)
            await tool_session.commit()
            stored_output = all_raw_lines if len(all_raw_lines) <= 1000 else None
            await complete_tool_execution(tool_session, execution.id, "completed", raw_output=stored_output)
            logger.info("Stage [%s] tool [%s]: %d findings (%d chunk(s))", stage, tool_name, count, len(chunks))
            return count
        except Exception as exc:
            logger.error("Stage [%s] tool [%s] failed: %s", stage, tool_name, exc)
            await complete_tool_execution(tool_session, execution.id, "errored", error_msg=str(exc))
            return 0
        finally:
            # Signal dependents that this tool is done (even on error/skip).
            if ready_events and tool_name in ready_events:
                ready_events[tool_name].set()


async def _run_stage(
    stage: str,
    tools: list[dict],
    scan_run_id,
    org_id: uuid.UUID,
    mode: str,
    session: AsyncSession,
) -> int:
    """Run all tools in a single stage concurrently. Returns total findings."""
    targets = await collect_assets_for_stage(session, scan_run_id, org_id, stage)

    if not targets:
        logger.info("Stage [%s]: no targets — skipping", stage)
        return 0

    logger.info("Stage [%s]: %d target(s), %d tool(s)", stage, len(targets), len(tools))

    # Build asyncio.Event map for depends_on signalling.
    ready_events: dict[str, asyncio.Event] = {
        d["name"]: asyncio.Event() for d in tools
    }

    coros = [
        _run_single_tool(stage, descriptor, scan_run_id, org_id, mode, session, targets, ready_events)
        for descriptor in tools
    ]

    results = await asyncio.gather(*coros, return_exceptions=True)

    stage_findings = 0
    for descriptor, result in zip(tools, results):
        if isinstance(result, BaseException):
            logger.error(
                "Stage [%s] tool [%s] raised unexpected exception: %s",
                stage, descriptor["name"], result,
            )
        else:
            stage_findings += result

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

    try:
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

        final_status = "completed"
    except Exception as exc:
        logger.error("Scan %s failed: %s", scan_run.id, exc)
        final_status = "failed"
    finally:
        await update_scan_run_status(session, scan_run.id, org_id, final_status, finished_at=_utcnow())

    logger.info(
        "Scan run %s done — %d total findings %s",
        scan_run.id, total_findings,
        {s: c for s, c in stage_results.items() if c > 0},
    )

    return {
        "scan_run_id": str(scan_run.id),
        "status": final_status,
        "mode": mode,
        "targets": targets,
        "total_findings": total_findings,
        "stage_results": stage_results,
        "warnings": warnings,
    }
