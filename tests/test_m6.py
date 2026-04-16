"""M6: Multi-target, stage/tool filter, asset pre-seed, warnings tests."""
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from src.api import app, API_KEY

AUTH = {"X-API-Key": API_KEY}


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


# ---------------------------------------------------------------------------
# Engine — stage filter
# ---------------------------------------------------------------------------

async def test_engine_stage_filter_discovery_only():
    """When stages=['discovery'], only discovery tools run."""
    from src.engine import run_scan

    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()
    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_exe = MagicMock(); fake_exe.id = uuid.uuid4()

    run_tool_calls = []

    async def capture_run_tool(descriptor, *args, **kwargs):
        run_tool_calls.append(descriptor["name"])
        return []

    with patch("src.engine.load_tools", return_value=[
        {"name": "subfinder", "stage": "discovery", "tier": 1, "enabled": True},
        {"name": "nmap", "stage": "enumeration", "tier": 1, "enabled": True},
        {"name": "nuclei", "stage": "vuln_scan", "tier": 1, "enabled": True},
    ]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=fake_exe), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", side_effect=capture_run_tool), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=0), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["t.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        result = await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), stages=["discovery"], session=AsyncMock())

    assert run_tool_calls == ["subfinder"]
    assert "discovery" in result["stage_results"]
    assert "enumeration" not in result["stage_results"]
    assert "vuln_scan" not in result["stage_results"]


async def test_engine_tool_filter():
    """When tools_filter=['subfinder'], only subfinder runs even if nmap is in same stage."""
    from src.engine import run_scan

    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()
    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_exe = MagicMock(); fake_exe.id = uuid.uuid4()

    run_tool_calls = []

    async def capture_run_tool(descriptor, *args, **kwargs):
        run_tool_calls.append(descriptor["name"])
        return []

    with patch("src.engine.load_tools", return_value=[
        {"name": "subfinder", "stage": "discovery", "tier": 1, "enabled": True},
        {"name": "amass", "stage": "discovery", "tier": 1, "enabled": True},
    ]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=fake_exe), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", side_effect=capture_run_tool), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=0), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["t.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), tools_filter=["subfinder"], session=AsyncMock())

    assert "subfinder" in run_tool_calls
    assert "amass" not in run_tool_calls


async def test_engine_invalid_stage_raises():
    from src.engine import run_scan
    with pytest.raises(ValueError, match="Unknown stage"):
        await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), stages=["nonexistent"], session=AsyncMock())


async def test_engine_multi_target_registers_all_seeds():
    """All targets in the list are registered as seed scan_targets."""
    from src.engine import run_scan

    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()

    add_calls = []

    async def capture_add(session, scan_run_id, asset_id, origin="seed"):
        add_calls.append(origin)

    with patch("src.engine.load_tools", return_value=[]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", side_effect=capture_add):

        result = await run_scan(
            ["example.com", "sub.example.com", "other.com"],
            org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"),
            session=AsyncMock(),
        )

    assert add_calls.count("seed") == 3


async def test_engine_vuln_scan_without_discovery_warns():
    """Requesting vuln_scan without discovery produces a warning."""
    from src.engine import run_scan

    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()

    with patch("src.engine.load_tools", return_value=[]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine._has_prior_discovery", new_callable=AsyncMock, return_value=False):

        result = await run_scan(
            ["example.com"],
            org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"),
            stages=["vuln_scan"],
            session=AsyncMock(),
        )

    assert len(result["warnings"]) > 0
    assert "vuln_scan" in result["warnings"][0]


async def test_engine_warnings_empty_when_discovery_present():
    """No warning when discovery + vuln_scan both requested."""
    from src.engine import run_scan

    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()
    fake_exe = MagicMock(); fake_exe.id = uuid.uuid4()

    with patch("src.engine.load_tools", return_value=[
        {"name": "subfinder", "stage": "discovery", "tier": 1, "enabled": True},
        {"name": "nuclei", "stage": "vuln_scan", "tier": 1, "enabled": True},
    ]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=fake_exe), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=0), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["t.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        result = await run_scan(
            ["example.com"],
            org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"),
            stages=["discovery", "vuln_scan"],
            session=AsyncMock(),
        )

    assert result["warnings"] == []


async def test_engine_stage_results_only_has_run_stages():
    """stage_results only contains stages that actually ran."""
    from src.engine import run_scan

    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()
    fake_exe = MagicMock(); fake_exe.id = uuid.uuid4()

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
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=2), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["t.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        result = await run_scan(
            ["example.com"],
            org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"),
            stages=["discovery"],
            session=AsyncMock(),
        )

    assert list(result["stage_results"].keys()) == ["discovery"]


# ---------------------------------------------------------------------------
# API — POST /scans with stages/tools
# ---------------------------------------------------------------------------

async def test_api_scan_stage_filter_in_response(client):
    from src.api import app
    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        commit=AsyncMock(), refresh=AsyncMock()
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)
    mock_redis = AsyncMock()
    mock_redis.enqueue_job = AsyncMock()
    app.state.redis_pool = mock_redis

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx), \
         patch("src.repositories.create_scan_run", new_callable=AsyncMock, return_value=fake_run):
        resp = await client.post("/scans", json={
            "org_id": "00000000-0000-0000-0000-000000000001", "targets": ["example.com"],
            "stages": ["discovery"],
        }, headers=AUTH)

    assert resp.status_code == 200
    data = resp.json()
    assert "discovery" in data["message"]


async def test_api_scan_vuln_only_returns_warning(client):
    from src.api import app
    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        commit=AsyncMock(), refresh=AsyncMock()
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)
    mock_redis = AsyncMock()
    mock_redis.enqueue_job = AsyncMock()
    app.state.redis_pool = mock_redis

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx), \
         patch("src.repositories.create_scan_run", new_callable=AsyncMock, return_value=fake_run):
        resp = await client.post("/scans", json={
            "org_id": "00000000-0000-0000-0000-000000000001", "targets": ["example.com"],
            "stages": ["vuln_scan"],
        }, headers=AUTH)

    assert resp.status_code == 200
    data = resp.json()
    assert len(data["warnings"]) > 0


async def test_api_scan_invalid_stage_returns_422(client):
    resp = await client.post("/scans", json={
        "org_id": "00000000-0000-0000-0000-000000000001", "targets": ["example.com"],
        "stages": ["not_a_real_stage"],
    }, headers=AUTH)
    assert resp.status_code == 422


async def test_api_scan_invalid_mode_returns_422(client):
    resp = await client.post("/scans", json={
        "org_id": "00000000-0000-0000-0000-000000000001", "targets": ["example.com"],
        "mode": "badmode",
    }, headers=AUTH)
    assert resp.status_code == 422


async def test_api_scan_empty_targets_returns_422(client):
    resp = await client.post("/scans", json={"org_id": "00000000-0000-0000-0000-000000000001", "targets": []}, headers=AUTH)
    assert resp.status_code == 422


async def test_api_scan_multi_target_message(client):
    from src.api import app
    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        commit=AsyncMock(), refresh=AsyncMock()
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)
    mock_redis = AsyncMock()
    mock_redis.enqueue_job = AsyncMock()
    app.state.redis_pool = mock_redis

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx), \
         patch("src.repositories.create_scan_run", new_callable=AsyncMock, return_value=fake_run):
        resp = await client.post("/scans", json={
            "org_id": "00000000-0000-0000-0000-000000000001", "targets": ["a.com", "b.com", "c.com"],
        }, headers=AUTH)

    assert resp.status_code == 200
    assert "3 target(s)" in resp.json()["message"]


# ---------------------------------------------------------------------------
# API — POST /assets (pre-seed)
# ---------------------------------------------------------------------------

async def test_api_post_assets_seeds_and_returns(client):
    fake_asset = MagicMock()
    fake_asset.id = uuid.uuid4()
    fake_asset.type = "domain"
    fake_asset.value = "example.com"

    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock())
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx), \
         patch("src.api.upsert_asset", new_callable=AsyncMock, return_value=fake_asset):
        resp = await client.post("/assets", json={
            "assets": [{"type": "domain", "value": "example.com"}]
        }, headers=AUTH)

    assert resp.status_code == 200
    data = resp.json()
    assert data["seeded"] == 1
    assert data["assets"][0]["value"] == "example.com"


async def test_api_post_assets_invalid_type_returns_422(client):
    resp = await client.post("/assets", json={
        "assets": [{"type": "ftp", "value": "example.com"}]
    }, headers=AUTH)
    assert resp.status_code == 422


async def test_api_post_assets_empty_list_returns_400(client):
    resp = await client.post("/assets", json={"assets": []}, headers=AUTH)
    assert resp.status_code == 400


async def test_api_post_assets_no_auth_returns_401(client):
    resp = await client.post("/assets", json={
        "assets": [{"type": "domain", "value": "x.com"}]
    })
    assert resp.status_code == 401


async def test_api_post_assets_multi(client):
    def make_asset(t, v):
        a = MagicMock(); a.id = uuid.uuid4(); a.type = t; a.value = v
        return a

    assets = [make_asset("domain", "a.com"), make_asset("ip", "1.2.3.4")]
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock())
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx), \
         patch("src.api.upsert_asset", new_callable=AsyncMock, side_effect=assets):
        resp = await client.post("/assets", json={
            "assets": [
                {"type": "domain", "value": "a.com"},
                {"type": "ip", "value": "1.2.3.4"},
            ]
        }, headers=AUTH)

    assert resp.status_code == 200
    assert resp.json()["seeded"] == 2
