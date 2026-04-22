"""Async repository layer — all DB operations go through here."""
import hashlib
import uuid
from datetime import datetime, timezone

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Asset, Finding, ScanRun, ScanTarget, ToolExecution, ToolRegistry


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --- Asset ---

async def upsert_asset(
    session: AsyncSession,
    org_id: uuid.UUID,
    type_: str,
    value: str,
    tags: dict | None = None,
) -> Asset:
    stmt = (
        pg_insert(Asset)
        .values(org_id=org_id, type=type_, value=value, tags=tags or {})
        .on_conflict_do_update(
            constraint="uq_asset_org_type_value",
            set_={"updated_at": _utcnow()},
        )
        .returning(Asset)
    )
    result = await session.execute(stmt)
    return result.scalar_one()


async def get_asset_by_value(
    session: AsyncSession,
    org_id: uuid.UUID,
    value: str,
) -> Asset | None:
    result = await session.execute(
        select(Asset)
        .where(Asset.org_id == org_id)
        .where(Asset.value == value)
    )
    return result.scalar_one_or_none()


# --- ScanRun ---

async def create_scan_run(
    session: AsyncSession,
    org_id: uuid.UUID,
    mode: str = "full",
    config: dict | None = None,
) -> ScanRun:
    run = ScanRun(org_id=org_id, mode=mode, config=config or {})
    session.add(run)
    await session.commit()
    await session.refresh(run)
    return run


async def update_scan_run_status(
    session: AsyncSession,
    scan_run_id: uuid.UUID,
    org_id: uuid.UUID,
    status: str,
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
) -> None:
    values: dict = {"status": status}
    if started_at is not None:
        values["started_at"] = started_at
    if finished_at is not None:
        values["finished_at"] = finished_at
    await session.execute(
        update(ScanRun)
        .where(ScanRun.id == scan_run_id)
        .where(ScanRun.org_id == org_id)
        .values(**values)
    )
    await session.commit()


# --- ScanTarget ---

async def add_scan_target(
    session: AsyncSession, scan_run_id: uuid.UUID, asset_id: uuid.UUID, origin: str = "seed"
) -> None:
    stmt = (
        pg_insert(ScanTarget)
        .values(scan_run_id=scan_run_id, asset_id=asset_id, origin=origin)
        .on_conflict_do_nothing()
    )
    await session.execute(stmt)
    await session.commit()


# --- ToolExecution ---

async def create_tool_execution(
    session: AsyncSession,
    scan_run_id: uuid.UUID,
    tool_name: str,
    stage: str,
    tier: int = 1,
    chunk_index: int = 0,
    chunk_total: int = 1,
) -> ToolExecution:
    exe = ToolExecution(
        scan_run_id=scan_run_id,
        tool_name=tool_name,
        stage=stage,
        tier=tier,
        chunk_index=chunk_index,
        chunk_total=chunk_total,
    )
    session.add(exe)
    await session.commit()
    await session.refresh(exe)
    return exe


async def complete_tool_execution(
    session: AsyncSession,
    execution_id: uuid.UUID,
    status: str,
    raw_output: list | None = None,
    error_msg: str | None = None,
) -> None:
    await session.execute(
        update(ToolExecution)
        .where(ToolExecution.id == execution_id)
        .values(status=status, finished_at=_utcnow(), raw_output=raw_output, error_msg=error_msg)
    )
    await session.commit()


# --- Finding ---

def build_fingerprint(
    tool_name: str,
    asset_value: str,
    finding_type: str,
    template_id: str = "",
    matcher_name: str = "",
) -> str:
    """Stable across scans — no scan_run_id in hash.

    template_id and matcher_name are nuclei-specific discriminators that
    prevent multiple templates firing on the same asset from collapsing
    into a single finding via the uq_findings_asset_fingerprint constraint.
    Both default to "" so existing callers (subfinder etc.) are unaffected.
    """
    raw = f"{tool_name}:{asset_value}:{finding_type}"
    if template_id:
        raw += f":{template_id}"
    if matcher_name:
        raw += f":{matcher_name}"
    return hashlib.sha256(raw.encode()).hexdigest()


def _confidence(source_count: int) -> str:
    if source_count >= 4:
        return "high"
    if source_count >= 2:
        return "medium"
    return "low"


async def upsert_finding(
    session: AsyncSession,
    org_id: uuid.UUID,
    asset_id: uuid.UUID,
    scan_run_id: uuid.UUID,
    tool_name: str,
    finding_type: str,
    title: str,
    fingerprint: str,
    severity: str | None = None,
    detail: dict | None = None,
    ocsf: dict | None = None,
) -> Finding:
    stmt = (
        pg_insert(Finding)
        .values(
            org_id=org_id,
            asset_id=asset_id,
            scan_run_id=scan_run_id,
            tool_name=tool_name,
            finding_type=finding_type,
            severity=severity,
            title=title,
            detail=detail or {},
            ocsf=ocsf,
            fingerprint=fingerprint,
            source_count=1,
            confidence="low",
            sources=[tool_name],
        )
        .on_conflict_do_update(
            constraint="uq_findings_asset_fingerprint",
            set_={
                "last_seen":    _utcnow(),
                "source_count": Finding.source_count + 1,
                "severity":     pg_insert(Finding).excluded.severity,
                "title":        pg_insert(Finding).excluded.title,
                "detail":       pg_insert(Finding).excluded.detail,
                "ocsf":         pg_insert(Finding).excluded.ocsf,
                "scan_run_id":  pg_insert(Finding).excluded.scan_run_id,
            },
        )
        .returning(Finding)
    )
    result = await session.execute(stmt)
    finding = result.scalar_one()
    new_conf = _confidence(finding.source_count)
    if finding.confidence != new_conf:
        await session.execute(
            update(Finding).where(Finding.id == finding.id).values(confidence=new_conf)
        )
    await session.refresh(finding)
    return finding


async def get_findings(
    session: AsyncSession,
    org_id: uuid.UUID,
    status: str | None = None,
) -> list[Finding]:
    """Return all findings for an org, optionally filtered by status."""
    query = select(Finding).where(Finding.org_id == org_id)
    if status is not None:
        query = query.where(Finding.status == status)
    result = await session.execute(query)
    return list(result.scalars().all())


async def update_finding_status(
    session: AsyncSession,
    org_id: uuid.UUID,
    finding_id: uuid.UUID,
    status: str,
) -> bool:
    """Update finding status. Returns True if found and updated, False if not found."""
    from datetime import datetime, timezone
    valid = {'open', 'acknowledged', 'resolved', 'false_positive'}
    if status not in valid:
        raise ValueError(f"Invalid status: {status}")
    result = await session.execute(
        select(Finding)
        .where(Finding.id == finding_id)
        .where(Finding.org_id == org_id)
    )
    finding = result.scalar_one_or_none()
    if finding is None:
        return False
    finding.status = status
    if status == 'resolved':
        finding.resolved_at = datetime.now(timezone.utc)
    await session.commit()
    return True


# --- ToolRegistry ---

async def sync_tool_registry(session: AsyncSession, tools: list[dict]) -> None:
    """Upsert all tool descriptors in a single transaction."""
    for tool in tools:
        stmt = (
            pg_insert(ToolRegistry)
            .values(name=tool["name"], stage=tool["stage"], version=tool.get("version"),
                    enabled=tool.get("enabled", True), config=tool)
            .on_conflict_do_update(
                index_elements=["name"],
                set_={"stage": tool["stage"], "version": tool.get("version"),
                      "enabled": tool.get("enabled", True), "config": tool},
            )
        )
        await session.execute(stmt)
    if tools:
        await session.commit()
