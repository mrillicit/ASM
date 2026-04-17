"""M6: FastAPI REST API — multi-target, stage/tool filters, asset pre-seeding."""
import logging
import os
import uuid
from contextlib import asynccontextmanager
from typing import Annotated

import arq
from arq.connections import RedisSettings
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .database import AsyncSessionLocal
from .models import Asset, Finding, Organization, ScanRun
from .repositories import upsert_asset
from .stage_gate import STAGE_ORDER

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")

logger = logging.getLogger(__name__)

API_KEY = os.environ.get("API_KEY", "changeme")


@asynccontextmanager
async def lifespan(application: FastAPI):
    application.state.redis_pool = await arq.create_pool(
        RedisSettings.from_dsn(REDIS_URL)
    )
    # Ensure a default organization exists so migration backfill has a target org
    _default_org_id = uuid.UUID("00000000-0000-0000-0000-000000000001")
    async with AsyncSessionLocal() as _session:
        _result = await _session.execute(select(Organization))
        if _result.scalar_one_or_none() is None:
            _session.add(Organization(id=_default_org_id, name="default"))
            await _session.commit()
            logger.info("Created default organization")
    yield
    await application.state.redis_pool.aclose()


app = FastAPI(title="ASM Platform", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

async def require_api_key(x_api_key: Annotated[str | None, Header()] = None) -> str:
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")
    return x_api_key


async def get_session() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        yield session


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    org_id: str          # UUID of the organization this scan belongs to
    targets: list[str]
    mode: str = "full"
    stages: list[str] | None = None       # e.g. ["discovery"] to run only discovery
    tools: list[str] | None = None        # e.g. ["subfinder"] to restrict tools

    @field_validator("org_id")
    @classmethod
    def validate_org_id(cls, v: str) -> str:
        try:
            uuid.UUID(v)
        except ValueError:
            raise ValueError("org_id must be a valid UUID")
        return v

    @field_validator("targets")
    @classmethod
    def targets_not_empty(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("targets must not be empty")
        return v

    @field_validator("mode")
    @classmethod
    def mode_valid(cls, v: str) -> str:
        if v not in ("full", "quick"):
            raise ValueError("mode must be 'full' or 'quick'")
        return v

    @field_validator("stages")
    @classmethod
    def stages_valid(cls, v: list[str] | None) -> list[str] | None:
        if v is not None:
            invalid = [s for s in v if s not in STAGE_ORDER]
            if invalid:
                raise ValueError(f"Unknown stage(s): {invalid}. Valid: {STAGE_ORDER}")
        return v


class ScanResponse(BaseModel):
    scan_run_id: str
    status: str
    message: str
    warnings: list[str] = []


class AssetSeedItem(BaseModel):
    type: str        # "domain" | "ip" | "url"
    value: str

    @field_validator("type")
    @classmethod
    def type_valid(cls, v: str) -> str:
        if v not in ("domain", "ip", "url"):
            raise ValueError("type must be 'domain', 'ip', or 'url'")
        return v


class AssetSeedRequest(BaseModel):
    org_id: str | None = None    # UUID of the organization these assets belong to
    assets: list[AssetSeedItem]

    @field_validator("org_id")
    @classmethod
    def validate_org_id(cls, v: str | None) -> str | None:
        if v is not None:
            try:
                uuid.UUID(v)
            except ValueError:
                raise ValueError("org_id must be a valid UUID")
        return v


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/health")
async def health():
    return {"status": "ok", "service": "asm-platform"}


# ---------------------------------------------------------------------------
# Organization management
# ---------------------------------------------------------------------------

class OrgCreateRequest(BaseModel):
    name: str


@app.post("/orgs", dependencies=[Depends(require_api_key)], status_code=201)
async def create_org(
    body: OrgCreateRequest,
    session: AsyncSession = Depends(get_session),
):
    org = Organization(name=body.name)
    session.add(org)
    await session.commit()
    await session.refresh(org)
    return {
        "id": str(org.id),
        "name": org.name,
        "created_at": org.created_at.isoformat() if org.created_at else None,
    }


@app.get("/orgs", dependencies=[Depends(require_api_key)])
async def list_orgs(session: AsyncSession = Depends(get_session)):
    result = await session.execute(select(Organization).order_by(Organization.created_at))
    orgs = result.scalars().all()
    return {
        "orgs": [
            {
                "id": str(o.id),
                "name": o.name,
                "created_at": o.created_at.isoformat() if o.created_at else None,
            }
            for o in orgs
        ]
    }


@app.get("/orgs/{org_id}", dependencies=[Depends(require_api_key)])
async def get_org(org_id: str, session: AsyncSession = Depends(get_session)):
    try:
        org_uuid = uuid.UUID(org_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid org_id")
    result = await session.execute(select(Organization).where(Organization.id == org_uuid))
    org = result.scalar_one_or_none()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    return {
        "id": str(org.id),
        "name": org.name,
        "created_at": org.created_at.isoformat() if org.created_at else None,
    }


@app.post("/scans", dependencies=[Depends(require_api_key)])
async def trigger_scan(body: ScanRequest):
    from .repositories import create_scan_run

    # Pre-create a pending scan_run so we can return its ID immediately
    async with AsyncSessionLocal() as session:
        scan_run = await create_scan_run(session, uuid.UUID(body.org_id), mode=body.mode, config={
            "stages": body.stages or [],
            "tools": body.tools or [],
        })
        scan_run_id = scan_run.id

    warnings: list[str] = []
    if body.stages and "vuln_scan" in body.stages and "discovery" not in body.stages:
        warnings.append(
            "vuln_scan stage requested without discovery — "
            "ensure assets are pre-seeded via POST /assets or prior scan exists."
        )

    # Enqueue the scan job into Redis for the ARQ worker pool
    redis_pool = app.state.redis_pool
    await redis_pool.enqueue_job(
        "run_scan_task",
        str(scan_run_id),
        body.targets,
        body.mode,
        body.stages,
        body.tools,
        body.org_id,
    )
    logger.info("Enqueued scan job scan_run_id=%s", scan_run_id)

    n = len(body.targets)
    stage_info = f" (stages: {body.stages})" if body.stages else ""
    tool_info = f" (tools: {body.tools})" if body.tools else ""

    return ScanResponse(
        scan_run_id=str(scan_run_id),
        status="pending",
        message=f"Scan queued for {n} target(s){stage_info}{tool_info}",
        warnings=warnings,
    )


@app.get("/scans/{scan_run_id}", dependencies=[Depends(require_api_key)])
async def get_scan(
    scan_run_id: str,
    session: AsyncSession = Depends(get_session),
    org_id: str | None = Query(None),
):
    try:
        run_uuid = uuid.UUID(scan_run_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid scan_run_id")
    if org_id is not None:
        try:
            uuid.UUID(org_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid org_id")

    result = await session.execute(select(ScanRun).where(ScanRun.id == run_uuid))
    scan_run = result.scalar_one_or_none()
    if not scan_run:
        raise HTTPException(status_code=404, detail="Scan run not found")

    findings_count = await session.execute(
        text("SELECT COUNT(*) FROM findings WHERE scan_run_id = :id"),
        {"id": run_uuid},
    )
    count = findings_count.scalar()

    return {
        "scan_run_id": str(scan_run.id),
        "status": scan_run.status,
        "mode": scan_run.mode,
        "config": scan_run.config,
        "created_at": scan_run.created_at.isoformat() if scan_run.created_at else None,
        "started_at": scan_run.started_at.isoformat() if scan_run.started_at else None,
        "finished_at": scan_run.finished_at.isoformat() if scan_run.finished_at else None,
        "total_findings": count,
    }


@app.get("/scans/{scan_run_id}/targets", dependencies=[Depends(require_api_key)])
async def get_scan_targets(
    scan_run_id: str,
    session: AsyncSession = Depends(get_session),
):
    """Return all seed + discovered assets for this scan run."""
    from .models import ScanTarget
    try:
        run_uuid = uuid.UUID(scan_run_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid scan_run_id")

    result = await session.execute(
        select(Asset, ScanTarget.origin)
        .join(ScanTarget, ScanTarget.asset_id == Asset.id)
        .where(ScanTarget.scan_run_id == run_uuid)
        .order_by(ScanTarget.origin, Asset.type, Asset.value)
    )
    rows = result.all()
    return {
        "scan_run_id": scan_run_id,
        "count": len(rows),
        "targets": [
            {"id": str(a.id), "type": a.type, "value": a.value, "origin": origin}
            for a, origin in rows
        ],
    }


@app.get("/scans/{scan_run_id}/tool_summary", dependencies=[Depends(require_api_key)])
async def get_scan_tool_summary(
    scan_run_id: str,
    session: AsyncSession = Depends(get_session),
):
    """Return per-tool execution stats and finding counts for a scan run."""
    from .models import ToolExecution
    try:
        run_uuid = uuid.UUID(scan_run_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid scan_run_id")

    result = await session.execute(
        text("""
            SELECT te.tool_name, te.stage, te.status,
                   EXTRACT(EPOCH FROM (te.finished_at - te.started_at))::int as duration_s,
                   COUNT(f.id) as findings_count
            FROM tool_executions te
            LEFT JOIN findings f ON f.scan_run_id = te.scan_run_id
                AND f.tool_name = te.tool_name
            WHERE te.scan_run_id = :scan_run_id
            GROUP BY te.tool_name, te.stage, te.status, te.started_at, te.finished_at
            ORDER BY te.started_at
        """),
        {"scan_run_id": run_uuid},
    )
    rows = result.fetchall()
    return {
        "scan_run_id": scan_run_id,
        "tools": [
            {
                "tool_name": r.tool_name,
                "stage": r.stage,
                "status": r.status,
                "duration_s": r.duration_s,
                "findings_count": r.findings_count,
            }
            for r in rows
        ],
    }


@app.get("/scans/{scan_run_id}/findings", dependencies=[Depends(require_api_key)])
async def get_findings(
    scan_run_id: str,
    session: AsyncSession = Depends(get_session),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    tool: str | None = Query(None),
    severity: str | None = Query(None),
    domain: str | None = Query(None),
    org_id: str | None = Query(None),
):
    try:
        run_uuid = uuid.UUID(scan_run_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid scan_run_id")

    query = (
        select(Finding, Asset.value.label("asset_value"), Asset.type.label("asset_type"))
        .join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.scan_run_id == run_uuid)
        .order_by(Finding.tool_name, Finding.first_seen)
    )
    if tool:
        query = query.where(Finding.tool_name == tool)
    if severity:
        query = query.where(Finding.severity == severity)
    if domain:
        query = query.where(Asset.value.ilike(f"%{domain}%"))
    if org_id is not None:
        try:
            org_uuid = uuid.UUID(org_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid org_id")
        query = query.where(Asset.org_id == org_uuid)

    count_query = (
        select(func.count())
        .select_from(Finding)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(Finding.scan_run_id == run_uuid)
    )
    if tool:
        count_query = count_query.where(Finding.tool_name == tool)
    if severity:
        count_query = count_query.where(Finding.severity == severity)
    if domain:
        count_query = count_query.where(Asset.value.ilike(f"%{domain}%"))
    if org_id is not None:
        count_query = count_query.where(Asset.org_id == uuid.UUID(org_id))

    total_result = await session.execute(count_query)
    total = total_result.scalar()

    result = await session.execute(query.limit(limit).offset(offset))
    rows = result.all()

    return {
        "scan_run_id": scan_run_id,
        "limit": limit,
        "offset": offset,
        "count": len(rows),
        "total": total,
        "findings": [
            {
                "id": str(f.id),
                "asset_id": str(f.asset_id),
                "asset_value": asset_value,
                "asset_type": asset_type,
                "tool_name": f.tool_name,
                "finding_type": f.finding_type,
                "severity": f.severity,
                "title": f.title,
                "confidence": f.confidence,
                "source_count": f.source_count,
                "fingerprint": f.fingerprint,
                "first_seen": f.first_seen.isoformat() if f.first_seen else None,
                "last_seen": f.last_seen.isoformat() if f.last_seen else None,
                "detail": f.detail,
            }
            for f, asset_value, asset_type in rows
        ],
    }


@app.get("/assets", dependencies=[Depends(require_api_key)])
async def list_assets(
    session: AsyncSession = Depends(get_session),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    type_filter: str | None = Query(None, alias="type"),
    org_id: str | None = Query(None),
):
    query = select(Asset).order_by(Asset.created_at).limit(limit).offset(offset)
    if type_filter:
        query = query.where(Asset.type == type_filter)
    if org_id is not None:
        try:
            org_uuid = uuid.UUID(org_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid org_id")
        query = query.where(Asset.org_id == org_uuid)
    result = await session.execute(query)
    assets = result.scalars().all()
    return {
        "limit": limit,
        "offset": offset,
        "count": len(assets),
        "assets": [
            {
                "id": str(a.id),
                "type": a.type,
                "value": a.value,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in assets
        ],
    }


@app.get("/assets/{asset_id}/findings", dependencies=[Depends(require_api_key)])
async def get_asset_findings(
    asset_id: str,
    session: AsyncSession = Depends(get_session),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    try:
        asset_uuid = uuid.UUID(asset_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid asset_id")

    result = await session.execute(
        select(Finding)
        .where(Finding.asset_id == asset_uuid)
        .order_by(Finding.first_seen)
        .limit(limit)
        .offset(offset)
    )
    findings = result.scalars().all()

    return {
        "asset_id": asset_id,
        "limit": limit,
        "offset": offset,
        "count": len(findings),
        "findings": [
            {
                "id": str(f.id),
                "scan_run_id": str(f.scan_run_id),
                "tool_name": f.tool_name,
                "finding_type": f.finding_type,
                "severity": f.severity,
                "title": f.title,
                "confidence": f.confidence,
                "source_count": f.source_count,
                "fingerprint": f.fingerprint,
                "first_seen": f.first_seen.isoformat() if f.first_seen else None,
                "last_seen": f.last_seen.isoformat() if f.last_seen else None,
                "detail": f.detail,
            }
            for f in findings
        ],
    }


@app.get("/findings", dependencies=[Depends(require_api_key)])
async def list_findings(
    session: AsyncSession = Depends(get_session),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    severity: str | None = Query(None),
    tool: str | None = Query(None),
    asset: str | None = Query(None),
    domain: str | None = Query(None),
    org_id: str | None = Query(None),
):
    org_uuid: uuid.UUID | None = None
    if org_id is not None:
        try:
            org_uuid = uuid.UUID(org_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid org_id")

    query = (
        select(Finding, Asset.value.label("asset_value"), Asset.type.label("asset_type"))
        .join(Asset, Asset.id == Finding.asset_id)
        .order_by(Finding.first_seen)
        .limit(limit)
        .offset(offset)
    )
    if severity:
        query = query.where(Finding.severity == severity)
    if tool:
        query = query.where(Finding.tool_name == tool)
    if asset:
        try:
            asset_uuid = uuid.UUID(asset)
            query = query.where(Finding.asset_id == asset_uuid)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid asset UUID")
    if domain:
        query = query.where(Asset.value.ilike(f"%{domain}%"))
    if org_uuid is not None:
        query = query.where(Asset.org_id == org_uuid)

    # Count query (same filters, no limit/offset)
    count_query = (
        select(func.count())
        .select_from(Finding)
        .join(Asset, Asset.id == Finding.asset_id)
    )
    if severity:
        count_query = count_query.where(Finding.severity == severity)
    if tool:
        count_query = count_query.where(Finding.tool_name == tool)
    if asset:
        try:
            asset_uuid_for_count = uuid.UUID(asset)
            count_query = count_query.where(Finding.asset_id == asset_uuid_for_count)
        except ValueError:
            pass
    if domain:
        count_query = count_query.where(Asset.value.ilike(f"%{domain}%"))
    if org_uuid is not None:
        count_query = count_query.where(Asset.org_id == org_uuid)

    total_result = await session.execute(count_query)
    total = total_result.scalar()

    result = await session.execute(query)
    rows = result.all()

    return {
        "limit": limit,
        "offset": offset,
        "count": len(rows),
        "total": total,
        "findings": [
            {
                "id": str(f.id),
                "asset_id": str(f.asset_id),
                "asset_value": asset_value,
                "asset_type": asset_type,
                "scan_run_id": str(f.scan_run_id),
                "tool_name": f.tool_name,
                "finding_type": f.finding_type,
                "severity": f.severity,
                "title": f.title,
                "confidence": f.confidence,
                "source_count": f.source_count,
                "fingerprint": f.fingerprint,
                "first_seen": f.first_seen.isoformat() if f.first_seen else None,
                "last_seen": f.last_seen.isoformat() if f.last_seen else None,
                "detail": f.detail,
            }
            for f, asset_value, asset_type in rows
        ],
    }


@app.post("/assets", dependencies=[Depends(require_api_key)])
async def seed_assets(
    body: AssetSeedRequest,
    session: AsyncSession = Depends(get_session),
):
    """Pre-seed asset inventory — upserts assets so they exist before a scan."""
    if not body.assets:
        raise HTTPException(status_code=400, detail="assets list must not be empty")

    seeded = []
    async with AsyncSessionLocal() as db:
        for item in body.assets:
            asset = await upsert_asset(db, item.type, item.value)
            seeded.append({"id": str(asset.id), "type": asset.type, "value": asset.value})

    return {"seeded": len(seeded), "assets": seeded}


# ---------------------------------------------------------------------------
# Tool registry
# ---------------------------------------------------------------------------

@app.get("/tools", dependencies=[Depends(require_api_key)])
async def list_tools(session: AsyncSession = Depends(get_session)):
    from .models import ToolRegistry
    result = await session.execute(select(ToolRegistry).order_by(ToolRegistry.name))
    tools = result.scalars().all()
    return {
        "count": len(tools),
        "tools": [
            {
                "name": t.name,
                "stage": t.stage,
                "version": t.version,
                "enabled": t.enabled,
            }
            for t in tools
        ],
    }


class ToolPatchRequest(BaseModel):
    enabled: bool


@app.patch("/tools/{tool_name}", dependencies=[Depends(require_api_key)])
async def patch_tool(
    tool_name: str,
    body: ToolPatchRequest,
    session: AsyncSession = Depends(get_session),
):
    from .models import ToolRegistry
    from sqlalchemy import update as sa_update
    result = await session.execute(
        select(ToolRegistry).where(ToolRegistry.name == tool_name)
    )
    tool = result.scalar_one_or_none()
    if not tool:
        raise HTTPException(status_code=404, detail=f"Tool '{tool_name}' not found")
    await session.execute(
        sa_update(ToolRegistry).where(ToolRegistry.name == tool_name).values(enabled=body.enabled)
    )
    await session.commit()
    return {"name": tool_name, "enabled": body.enabled}
