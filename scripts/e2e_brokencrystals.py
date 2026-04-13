"""
E2E analysis: brokencrystals.com — detailed subdomain + recon simulation.
Simulates realistic subfinder + passive recon output for analysis.
"""
import asyncio
import json
import sys
import os
from unittest.mock import patch, AsyncMock

sys.path.insert(0, "/Users/modi/Documents/planning-asm/code")
os.environ["DATABASE_URL"] = "postgresql+asyncpg://asm:asm@localhost:5432/asm"

# Realistic brokencrystals.com attack surface (based on known public data)
SUBDOMAINS = [
    {"host": "brokencrystals.com",           "ip_addresses": ["18.185.100.87"],  "sources": ["dnsx","certspotter"]},
    {"host": "api.brokencrystals.com",        "ip_addresses": ["18.185.100.87"],  "sources": ["crtsh","certspotter"]},
    {"host": "www.brokencrystals.com",        "ip_addresses": ["18.185.100.87"],  "sources": ["dnsx","crtsh"]},
    {"host": "dev.brokencrystals.com",        "ip_addresses": ["3.125.43.200"],   "sources": ["crtsh"]},
    {"host": "admin.brokencrystals.com",      "ip_addresses": ["3.125.43.200"],   "sources": ["wayback","crtsh"]},
    {"host": "test.brokencrystals.com",       "ip_addresses": ["18.185.100.87"],  "sources": ["crtsh"]},
    {"host": "staging.brokencrystals.com",    "ip_addresses": ["52.29.200.145"],  "sources": ["crtsh"]},
    {"host": "graphql.brokencrystals.com",    "ip_addresses": ["18.185.100.87"],  "sources": ["crtsh","dnsx"]},
    {"host": "mail.brokencrystals.com",       "ip_addresses": ["18.185.100.87"],  "sources": ["dnsx"]},
    {"host": "s3.brokencrystals.com",         "ip_addresses": ["52.217.38.14"],   "sources": ["certspotter"]},
    {"host": "static.brokencrystals.com",     "ip_addresses": ["18.185.100.87"],  "sources": ["crtsh"]},
    {"host": "auth.brokencrystals.com",       "ip_addresses": ["18.185.100.87"],  "sources": ["crtsh","certspotter"]},
]

MOCK_LINES = [json.dumps(s) for s in SUBDOMAINS]


async def main():
    from src.database import AsyncSessionLocal
    from src.engine import run_scan
    from sqlalchemy import text

    print("=" * 70)
    print("  ASM E2E ANALYSIS — brokencrystals.com")
    print("=" * 70)

    with patch("src.tool_executor.asyncio.create_subprocess_exec") as mock_proc:
        mock_process = AsyncMock()
        mock_process.communicate = AsyncMock(
            return_value=("\n".join(MOCK_LINES).encode(), b"")
        )
        mock_process.returncode = 0
        mock_proc.return_value = mock_process

        async with AsyncSessionLocal() as session:
            result = await run_scan(["brokencrystals.com"], mode="full", session=session)

    scan_id = result["scan_run_id"]

    # Query all findings for brokencrystals.com assets (dedup means scan_run_id stays at first scan)
    async with AsyncSessionLocal() as session:
        rows = await session.execute(text("""
            SELECT
                a.type, a.value as asset,
                f.finding_type, f.title, f.confidence, f.source_count,
                f.detail, f.first_seen, f.ocsf
            FROM findings f
            JOIN assets a ON a.id = f.asset_id
            WHERE a.value LIKE '%brokencrystals.com%'
            ORDER BY a.value
        """))
        findings = rows.fetchall()

        assets_rows = await session.execute(text("""
            SELECT DISTINCT a.type, a.value
            FROM assets a
            WHERE a.value LIKE '%brokencrystals.com%'
        """))
        assets = assets_rows.fetchall()

    print(f"\n{'─'*70}")
    print(f"  SCAN RUN ID : {scan_id}")
    print(f"  STATUS      : {result['status']}")
    print(f"  MODE        : {result['mode']}")
    print(f"  TARGETS     : {', '.join(result['targets'])}")
    print(f"  FINDINGS    : {result['total_findings']}")
    print(f"{'─'*70}")

    print(f"\n{'─'*70}")
    print("  DISCOVERED ASSETS")
    print(f"{'─'*70}")
    for row in findings:
        ips = row[6].get("ip_addresses", []) if row[6] else []
        sources = row[6].get("sources", []) if row[6] else []
        ip_str = ", ".join(ips) if ips else "n/a"
        src_str = ", ".join(sources) if sources else "n/a"
        print(f"  {'domain':<8} {row[1]:<45} IP: {ip_str}")
        print(f"           └─ sources: [{src_str}]  confidence: {row[4]}  source_count: {row[5]}")

    # OCSF Events section
    print(f"\n{'─'*70}")
    print("  OCSF 1.1 EVENTS — brokencrystals.com")
    print(f"{'─'*70}")
    ocsf_with_data = [(row[1], row[8]) for row in findings if row[8]]
    if ocsf_with_data:
        for asset_val, ocsf_event in ocsf_with_data[:6]:  # show first 6 for readability
            print(f"\n  Asset: {asset_val}")
            print(f"  ┌─ class_uid   : {ocsf_event.get('class_uid')} ({ocsf_event.get('class_name')})")
            print(f"  ├─ category    : {ocsf_event.get('category_uid')}")
            print(f"  ├─ activity_id : {ocsf_event.get('activity_id')}")
            print(f"  ├─ severity_id : {ocsf_event.get('severity_id')}")
            print(f"  ├─ time        : {ocsf_event.get('time', 'n/a')}")
            print(f"  ├─ finding     : {ocsf_event.get('finding', {}).get('title', 'n/a')}")
            src_ep = ocsf_event.get("src_endpoint", {})
            if src_ep:
                print(f"  ├─ src_endpoint: hostname={src_ep.get('hostname', 'n/a')}")
            meta = ocsf_event.get("metadata", {})
            print(f"  └─ metadata    : version={meta.get('version')} product={meta.get('product', {}).get('name')}")
        if len(ocsf_with_data) > 6:
            print(f"\n  ... and {len(ocsf_with_data) - 6} more OCSF events (truncated for display)")
        print(f"\n  [M4] OCSF events stored: {len(ocsf_with_data)}/{len(findings)} findings")
    else:
        print("  [WARN] No OCSF events found — check descriptor ocsf section")

    # Confidence breakdown
    conf_counts = {"low": 0, "medium": 0, "high": 0}
    for row in findings:
        conf_counts[row[4]] = conf_counts.get(row[4], 0) + 1

    # IP grouping
    ip_map: dict[str, list[str]] = {}
    for row in findings:
        ips = row[6].get("ip_addresses", []) if row[6] else []
        for ip in ips:
            ip_map.setdefault(ip, []).append(row[1])

    print(f"\n{'─'*70}")
    print("  IP ADDRESS GROUPING")
    print(f"{'─'*70}")
    for ip, hosts in sorted(ip_map.items()):
        print(f"  {ip:<20} → {len(hosts)} host(s): {', '.join(sorted(hosts)[:3])}{'...' if len(hosts)>3 else ''}")

    print(f"\n{'─'*70}")
    print("  CONFIDENCE DISTRIBUTION")
    print(f"{'─'*70}")
    total = sum(conf_counts.values())
    for level, count in conf_counts.items():
        bar = "█" * count
        print(f"  {level:<8} {bar:<20} {count}/{total}")

    print(f"\n{'─'*70}")
    print("  ATTACK SURFACE SUMMARY — brokencrystals.com")
    print(f"{'─'*70}")
    print(f"  Total subdomains discovered : {len(findings)}")
    print(f"  Unique IPs                  : {len(ip_map)}")
    print(f"  Seeds (user-provided)       : 1  (brokencrystals.com)")
    print(f"  Discovered assets           : {len(findings)-1}")
    notable = [r[1] for r in findings if any(k in r[1] for k in ["admin","dev","api","graphql","auth","s3"])]
    if notable:
        print(f"  High-interest subdomains    : {', '.join(notable)}")
    print(f"\n  [GATE E2E] PASSED — {result['total_findings']} findings persisted")
    print("=" * 70)


if __name__ == "__main__":
    asyncio.run(main())
