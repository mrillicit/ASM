"""M5: Stage-gate logic — collects assets after each stage and feeds the next."""
import logging
import uuid

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Asset, Finding, ScanTarget
from .repositories import add_scan_target, upsert_asset

logger = logging.getLogger(__name__)

# Ordered pipeline stages — each gates the next
STAGE_ORDER = ["discovery", "enumeration", "vuln_scan"]

# Maps which asset types each stage produces that the next stage consumes
STAGE_ASSET_FEED: dict[str, dict] = {
    "discovery": {
        "produces": "domain",   # subfinder outputs domains
        "next_consumes": "domain",
    },
    "enumeration": {
        "produces": "ip",       # nmap outputs IPs
        "next_consumes": "url",  # vuln_scan works on URLs
    },
}


def stages_before(stage: str) -> list[str]:
    """Return all pipeline stages that run before the given stage."""
    if stage not in STAGE_ORDER:
        return []
    idx = STAGE_ORDER.index(stage)
    return STAGE_ORDER[:idx]


async def collect_assets_for_stage(
    session: AsyncSession,
    scan_run_id: uuid.UUID,
    org_id: uuid.UUID,
    stage: str,
) -> list[str]:
    """
    Return asset values to use as targets for the given stage.

    - discovery: uses seed targets from scan_targets (origin='seed')
    - enumeration: uses domains discovered in discovery findings
    - vuln_scan: uses domains + IPs from prior findings, formatted as URLs
    """
    if stage == "discovery":
        result = await session.execute(
            select(Asset.value)
            .join(ScanTarget, ScanTarget.asset_id == Asset.id)
            .where(ScanTarget.scan_run_id == scan_run_id)
            .where(Asset.org_id == org_id)
            .where(ScanTarget.origin == "seed")
        )
        return [row[0] for row in result.fetchall()]

    if stage == "enumeration":
        # Use all domain, ip, and url assets linked to this scan (seed + discovered).
        # Bare domains are promoted to http:// URLs so URL-input tools (katana,
        # feroxbuster, gowitness, pd-httpx) receive crawlable targets.
        result = await session.execute(
            select(Asset.value, Asset.type)
            .join(ScanTarget, ScanTarget.asset_id == Asset.id)
            .where(ScanTarget.scan_run_id == scan_run_id)
            .where(Asset.org_id == org_id)
            .where(Asset.type.in_(["domain", "ip", "url"]))
        )
        targets = []
        seen = set()
        for value, asset_type in result.fetchall():
            if value not in seen:
                seen.add(value)
                targets.append(value)
            if asset_type == "domain":
                # Promote domain to http:// URL so URL-input tools crawl correctly
                http_url = f"http://{value}"
                if http_url not in seen:
                    seen.add(http_url)
                    targets.append(http_url)
        return targets

    if stage == "vuln_scan":
        # Use discovered domains formatted as URLs (http:// prefix for nuclei)
        result = await session.execute(
            select(Asset.value, Asset.type)
            .join(ScanTarget, ScanTarget.asset_id == Asset.id)
            .where(ScanTarget.scan_run_id == scan_run_id)
            .where(Asset.org_id == org_id)
        )
        targets = []
        for value, asset_type in result.fetchall():
            if asset_type == "domain":
                targets.append(f"https://{value}")
            elif asset_type == "ip":
                targets.append(value)
            else:
                targets.append(value)
        return targets

    return []


async def register_discovered_assets(
    session: AsyncSession,
    scan_run_id: uuid.UUID,
    org_id: uuid.UUID,
    stage: str,
) -> int:
    """
    After a stage completes, find all new assets in its findings and add them
    to scan_targets so the next stage picks them up.
    Returns the count of newly registered assets.
    """
    # Only discovery and enumeration feed the next stage
    if stage not in ("discovery", "enumeration"):
        return 0

    asset_type = STAGE_ASSET_FEED[stage]["produces"]

    # For enumeration, also promote url-type assets (katana crawled endpoints)
    # so vuln_scan tools (nuclei) receive the full crawled surface.
    asset_types = [asset_type]
    if stage == "enumeration":
        asset_types = [asset_type, "url"]

    # Get all assets from findings in this stage that aren't already scan_targets
    result = await session.execute(text("""
        SELECT DISTINCT a.id, a.value, a.type
        FROM findings f
        JOIN assets a ON a.id = f.asset_id
        JOIN tool_executions te ON te.scan_run_id = f.scan_run_id
            AND te.tool_name = f.tool_name
        WHERE f.scan_run_id = :scan_run_id
          AND te.stage = :stage
          AND a.type = ANY(:asset_types)
          AND a.id NOT IN (
              SELECT asset_id FROM scan_targets
              WHERE scan_run_id = :scan_run_id
          )
    """), {"scan_run_id": scan_run_id, "stage": stage, "asset_types": asset_types})

    rows = result.fetchall()
    count = 0
    for asset_id, asset_value, _ in rows:
        await add_scan_target(session, scan_run_id, asset_id, origin="discovered")
        count += 1
        logger.debug("Stage gate [%s]: registered %s as discovered target", stage, asset_value)

    # Promote IPs from dnsx detail.a[] so nmap/naabu can consume them in enumeration
    if stage == "discovery":
        ip_result = await session.execute(text("""
            SELECT DISTINCT jsonb_array_elements_text(f.detail->'a') AS ip
            FROM findings f
            JOIN tool_executions te ON te.scan_run_id = f.scan_run_id
                AND te.tool_name = f.tool_name
            WHERE f.scan_run_id = :scan_run_id
              AND te.stage = 'discovery'
              AND f.detail ? 'a'
              AND f.detail->'a' != 'null'::jsonb
        """), {"scan_run_id": scan_run_id})
        for (ip,) in ip_result.fetchall():
            if not ip:
                continue
            ip_asset = await upsert_asset(session, org_id, "ip", ip)
            existing = await session.execute(
                select(ScanTarget).where(
                    ScanTarget.scan_run_id == scan_run_id,
                    ScanTarget.asset_id == ip_asset.id,
                ).limit(1)
            )
            if not existing.scalar_one_or_none():
                await add_scan_target(session, scan_run_id, ip_asset.id, origin="discovered")
                count += 1
                logger.debug("Stage gate [discovery]: promoted IP %s from dns detail", ip)

    if count:
        logger.info("Stage gate [%s]: %d new assets registered for next stage", stage, count)
    return count


def group_tools_by_stage(tools: list[dict]) -> dict[str, list[dict]]:
    """Group tool descriptors by stage, preserving STAGE_ORDER."""
    grouped: dict[str, list[dict]] = {s: [] for s in STAGE_ORDER}
    for tool in tools:
        stage = tool.get("stage", "discovery")
        if stage not in grouped:
            grouped[stage] = []
        grouped[stage].append(tool)
    return grouped
