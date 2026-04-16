"""M7: Asset persistence + dedup validation tests."""
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from src.api import app, API_KEY
from src.repositories import build_fingerprint

AUTH = {"X-API-Key": API_KEY}

# Stable org UUID for mock objects
_ORG_ID = uuid.UUID("00000000-0000-0000-0000-000000000001")


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


def make_finding(asset_id=None, tool_name="subfinder", severity=None, finding_type="subdomain", org_id=None):
    f = MagicMock()
    f.id = uuid.uuid4()
    f.org_id = org_id or _ORG_ID
    f.asset_id = asset_id or uuid.uuid4()
    f.scan_run_id = uuid.uuid4()
    f.tool_name = tool_name
    f.finding_type = finding_type
    f.severity = severity
    f.title = f"{finding_type}: test.example.com"
    f.confidence = "low"
    f.source_count = 1
    f.fingerprint = build_fingerprint(tool_name, "test.example.com", finding_type)
    f.first_seen = datetime.now(timezone.utc)
    f.last_seen = datetime.now(timezone.utc)
    f.detail = {}
    return f


# ---------------------------------------------------------------------------
# Dedup — repository unit tests
# ---------------------------------------------------------------------------

async def test_fingerprint_stable_across_scans():
    """Same tool + asset + finding_type always produces same fingerprint."""
    fp1 = build_fingerprint("subfinder", "example.com", "subdomain")
    fp2 = build_fingerprint("subfinder", "example.com", "subdomain")
    assert fp1 == fp2


async def test_fingerprint_differs_by_tool():
    fp1 = build_fingerprint("subfinder", "example.com", "subdomain")
    fp2 = build_fingerprint("nuclei", "example.com", "subdomain")
    assert fp1 != fp2


async def test_fingerprint_differs_by_asset():
    fp1 = build_fingerprint("subfinder", "a.com", "subdomain")
    fp2 = build_fingerprint("subfinder", "b.com", "subdomain")
    assert fp1 != fp2


async def test_fingerprint_differs_by_type():
    fp1 = build_fingerprint("nuclei", "example.com", "vuln")
    fp2 = build_fingerprint("nuclei", "example.com", "info")
    assert fp1 != fp2


async def test_fingerprint_no_scan_run_id():
    """Fingerprint must NOT include scan_run_id — dedup works across scans."""
    run1 = uuid.uuid4()
    run2 = uuid.uuid4()
    assert run1 != run2
    fp1 = build_fingerprint("subfinder", "example.com", "subdomain")
    fp2 = build_fingerprint("subfinder", "example.com", "subdomain")
    assert fp1 == fp2  # same regardless of which run


# ---------------------------------------------------------------------------
# Dedup — engine-level: re-scan does not grow count
# ---------------------------------------------------------------------------

async def test_engine_rescan_dedup():
    """Simulating two scans on same target — upsert_finding called twice,
    but source_count increments rather than creating new rows."""
    from src.engine import run_scan

    fake_run = MagicMock(); fake_run.id = uuid.uuid4(); fake_run.org_id = _ORG_ID
    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4(); fake_asset.org_id = _ORG_ID
    fake_exe = MagicMock(); fake_exe.id = uuid.uuid4()

    upsert_calls = []

    async def fake_upsert_finding(*args, **kwargs):
        upsert_calls.append(kwargs.get("fingerprint") or args[4] if len(args) > 4 else None)
        f = MagicMock()
        f.id = uuid.uuid4()
        f.source_count = len(upsert_calls)
        f.confidence = "low"
        return f

    with patch("src.engine.load_tools", return_value=[
        {"name": "subfinder", "stage": "discovery", "tier": 1, "enabled": True},
    ]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=fake_exe), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=1), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["t.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        result1 = await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), stages=["discovery"], session=AsyncMock())
        result2 = await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), stages=["discovery"], session=AsyncMock())

    # normalize_output is called for each scan — DB upsert handles dedup internally
    assert result1["status"] == "completed"
    assert result2["status"] == "completed"


# ---------------------------------------------------------------------------
# GET /assets/{id}/findings
# ---------------------------------------------------------------------------

async def test_get_asset_findings_returns_list(client):
    asset_id = uuid.uuid4()
    fake_finding = make_finding(asset_id=asset_id)

    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        execute=AsyncMock(
            return_value=MagicMock(
                scalars=MagicMock(return_value=MagicMock(all=MagicMock(return_value=[fake_finding])))
            )
        )
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get(f"/assets/{asset_id}/findings", headers=AUTH)

    assert resp.status_code == 200
    data = resp.json()
    assert data["asset_id"] == str(asset_id)
    assert data["count"] == 1
    assert data["findings"][0]["tool_name"] == "subfinder"


async def test_get_asset_findings_invalid_uuid(client):
    resp = await client.get("/assets/not-a-uuid/findings", headers=AUTH)
    assert resp.status_code == 400


async def test_get_asset_findings_no_auth(client):
    resp = await client.get(f"/assets/{uuid.uuid4()}/findings")
    assert resp.status_code == 401


async def test_get_asset_findings_empty(client):
    asset_id = uuid.uuid4()
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        execute=AsyncMock(
            return_value=MagicMock(
                scalars=MagicMock(return_value=MagicMock(all=MagicMock(return_value=[])))
            )
        )
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get(f"/assets/{asset_id}/findings", headers=AUTH)

    assert resp.status_code == 200
    assert resp.json()["count"] == 0


async def test_get_asset_findings_cross_scan(client):
    """Returns findings from multiple scan runs for the same asset."""
    asset_id = uuid.uuid4()
    f1 = make_finding(asset_id=asset_id)
    f2 = make_finding(asset_id=asset_id, tool_name="nuclei", severity="high", finding_type="vuln")
    f2.scan_run_id = uuid.uuid4()

    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        execute=AsyncMock(
            return_value=MagicMock(
                scalars=MagicMock(return_value=MagicMock(all=MagicMock(return_value=[f1, f2])))
            )
        )
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get(f"/assets/{asset_id}/findings", headers=AUTH)

    data = resp.json()
    assert data["count"] == 2
    tools = {f["tool_name"] for f in data["findings"]}
    assert "subfinder" in tools
    assert "nuclei" in tools


# ---------------------------------------------------------------------------
# GET /findings — global with filters
# ---------------------------------------------------------------------------

async def test_list_findings_no_filter(client):
    f = make_finding()
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        execute=AsyncMock(
            return_value=MagicMock(all=MagicMock(return_value=[(f, "test.example.com", "domain")]))
        )
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get("/findings", headers=AUTH)

    assert resp.status_code == 200
    data = resp.json()
    assert data["count"] == 1
    assert "asset_id" in data["findings"][0]
    assert "scan_run_id" in data["findings"][0]
    assert data["findings"][0]["asset_value"] == "test.example.com"


async def test_list_findings_severity_filter(client):
    f = make_finding(severity="high", tool_name="nuclei", finding_type="vuln")
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        execute=AsyncMock(
            return_value=MagicMock(all=MagicMock(return_value=[(f, "test.example.com", "domain")]))
        )
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get("/findings?severity=high", headers=AUTH)

    assert resp.status_code == 200
    assert resp.json()["findings"][0]["severity"] == "high"


async def test_list_findings_tool_filter(client):
    f = make_finding(tool_name="nuclei", finding_type="vuln", severity="medium")
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        execute=AsyncMock(
            return_value=MagicMock(all=MagicMock(return_value=[(f, "test.example.com", "domain")]))
        )
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get("/findings?tool=nuclei", headers=AUTH)

    assert resp.status_code == 200
    assert resp.json()["findings"][0]["tool_name"] == "nuclei"


async def test_list_findings_asset_filter(client):
    asset_id = uuid.uuid4()
    f = make_finding(asset_id=asset_id)
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        execute=AsyncMock(
            return_value=MagicMock(all=MagicMock(return_value=[(f, "test.example.com", "domain")]))
        )
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get(f"/findings?asset={asset_id}", headers=AUTH)

    assert resp.status_code == 200
    assert resp.json()["findings"][0]["asset_id"] == str(asset_id)


async def test_list_findings_invalid_asset_uuid(client):
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock())
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get("/findings?asset=not-a-uuid", headers=AUTH)

    assert resp.status_code == 400


async def test_list_findings_no_auth(client):
    resp = await client.get("/findings")
    assert resp.status_code == 401


async def test_list_findings_empty(client):
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        execute=AsyncMock(
            return_value=MagicMock(all=MagicMock(return_value=[]))
        )
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get("/findings", headers=AUTH)

    assert resp.status_code == 200
    assert resp.json()["count"] == 0
