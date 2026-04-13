"""E2E test: live scan of brokencrystals.com with mocked subfinder output."""
import asyncio
import json
import sys
from unittest.mock import patch, AsyncMock

sys.path.insert(0, "/Users/modi/Documents/planning-asm/code")

DATABASE_URL = "postgresql+asyncpg://asm:asm@localhost:5432/asm"

# Realistic subfinder JSONL output for brokencrystals.com
MOCK_SUBFINDER_OUTPUT = [
    json.dumps({"host": "brokencrystals.com", "ip_addresses": ["104.21.30.150"], "sources": ["dnsx"]}),
    json.dumps({"host": "api.brokencrystals.com", "ip_addresses": ["104.21.30.150"], "sources": ["crtsh"]}),
    json.dumps({"host": "www.brokencrystals.com", "ip_addresses": ["104.21.30.150"], "sources": ["dnsx", "crtsh"]}),
    json.dumps({"host": "dev.brokencrystals.com", "ip_addresses": ["104.21.30.151"], "sources": ["crtsh"]}),
    json.dumps({"host": "admin.brokencrystals.com", "ip_addresses": ["104.21.30.152"], "sources": ["wayback"]}),
    json.dumps({"host": "test.brokencrystals.com", "ip_addresses": ["104.21.30.153"], "sources": ["crtsh"]}),
]


async def main():
    import os
    os.environ["DATABASE_URL"] = DATABASE_URL

    from src.database import AsyncSessionLocal
    from src.engine import run_scan

    print("=" * 60)
    print("ASM E2E TEST — brokencrystals.com")
    print("=" * 60)
    print(f"Mock subfinder output: {len(MOCK_SUBFINDER_OUTPUT)} subdomains")

    with patch("src.tool_executor.asyncio.create_subprocess_exec") as mock_proc:
        # Mock subprocess returning our JSONL output
        mock_process = AsyncMock()
        mock_process.communicate = AsyncMock(
            return_value=(
                "\n".join(MOCK_SUBFINDER_OUTPUT).encode(),
                b""
            )
        )
        mock_process.returncode = 0
        mock_proc.return_value = mock_process

        async with AsyncSessionLocal() as session:
            result = await run_scan(["brokencrystals.com"], mode="full", session=session)

    print("\n[SCAN RESULT]")
    print(json.dumps(result, indent=2))

    # Verify findings in DB
    from src.database import AsyncSessionLocal
    from sqlalchemy import text
    async with AsyncSessionLocal() as session:
        findings = await session.execute(
            text("SELECT f.title, f.confidence, a.value FROM findings f JOIN assets a ON a.id = f.asset_id WHERE a.value LIKE '%brokencrystals%' ORDER BY f.first_seen")
        )
        rows = findings.fetchall()

    print(f"\n[DB VERIFICATION] {len(rows)} findings saved:")
    for row in rows:
        print(f"  ✓ {row[0]} | confidence={row[1]} | asset={row[2]}")

    # Gate check
    assert result["status"] == "completed", "Scan must complete"
    assert result["total_findings"] >= len(MOCK_SUBFINDER_OUTPUT), f"Expected {len(MOCK_SUBFINDER_OUTPUT)} findings, got {result['total_findings']}"
    print(f"\n[GATE 1 E2E] PASSED — {result['total_findings']} findings persisted to PostgreSQL")


if __name__ == "__main__":
    asyncio.run(main())
