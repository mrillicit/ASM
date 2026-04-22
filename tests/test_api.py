"""M3: FastAPI REST API tests."""
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from src.api import app, API_KEY

AUTH = {"X-API-Key": API_KEY}

# Stable org UUID used as a placeholder for tests that need org_id in the body
_ORG_ID = "00000000-0000-0000-0000-000000000001"


@pytest.fixture
def mock_session():
    session = AsyncMock()
    return session


@pytest.fixture
def mock_session_ctx(mock_session):
    ctx = MagicMock()
    ctx.__aenter__ = AsyncMock(return_value=mock_session)
    ctx.__aexit__ = AsyncMock(return_value=False)
    return ctx


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

async def test_health():
    mock_session = AsyncMock()
    mock_pool = AsyncMock()
    mock_pool.ping = AsyncMock(return_value=True)

    with (
        patch("src.api.AsyncSessionLocal") as mock_factory,
        patch("src.api.arq.create_pool", new_callable=AsyncMock),
    ):
        mock_ctx = MagicMock()
        mock_ctx.__aenter__ = AsyncMock(return_value=mock_session)
        mock_ctx.__aexit__ = AsyncMock(return_value=False)
        mock_factory.return_value = mock_ctx

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
            app.state.redis_pool = mock_pool
            resp = await c.get("/health")

    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

async def test_trigger_scan_no_key(client):
    resp = await client.post("/scans", json={"org_id": "00000000-0000-0000-0000-000000000001", "targets": ["example.com"]})
    assert resp.status_code == 401


async def test_trigger_scan_wrong_key(client):
    resp = await client.post("/scans", json={"org_id": "00000000-0000-0000-0000-000000000001", "targets": ["example.com"]}, headers={"X-API-Key": "wrong"})
    assert resp.status_code == 401


async def test_get_assets_no_key(client):
    resp = await client.get("/assets")
    assert resp.status_code == 401


# ---------------------------------------------------------------------------
# POST /scans
# ---------------------------------------------------------------------------

async def test_trigger_scan_empty_targets(client):
    resp = await client.post("/scans", json={"targets": [], "org_id": _ORG_ID}, headers=AUTH)
    assert resp.status_code == 422  # Pydantic field_validator


async def test_trigger_scan_invalid_mode(client):
    resp = await client.post(
        "/scans",
        json={"targets": ["example.com"], "mode": "badmode", "org_id": _ORG_ID},
        headers=AUTH,
    )
    assert resp.status_code == 422  # Pydantic field_validator


async def test_trigger_scan_success(client, mock_session_ctx):
    from src.api import app
    fake_run = MagicMock()
    fake_run.id = uuid.uuid4()
    mock_session_ctx.__aenter__.return_value.execute = AsyncMock()
    mock_session_ctx.__aenter__.return_value.commit = AsyncMock()
    mock_session_ctx.__aenter__.return_value.refresh = AsyncMock()
    mock_redis = AsyncMock()
    mock_redis.enqueue_job = AsyncMock()
    app.state.redis_pool = mock_redis

    with patch("src.api.AsyncSessionLocal", return_value=mock_session_ctx), \
         patch("src.repositories.create_scan_run", new_callable=AsyncMock, return_value=fake_run):
        resp = await client.post(
            "/scans",
            json={"targets": ["example.com"], "org_id": _ORG_ID},
            headers=AUTH,
        )

    assert resp.status_code == 202
    data = resp.json()
    assert data["status"] == "pending"
    assert "scan_run_id" in data
    assert "message" in data


# ---------------------------------------------------------------------------
# GET /scans/{scan_run_id}
# ---------------------------------------------------------------------------

async def test_get_scan_invalid_uuid(client):
    resp = await client.get("/scans/not-a-uuid", headers=AUTH)
    assert resp.status_code == 400


async def test_get_scan_not_found(client, mock_session_ctx):
    mock_session_ctx.__aenter__.return_value.execute = AsyncMock(
        return_value=MagicMock(scalar_one_or_none=MagicMock(return_value=None))
    )
    with patch("src.api.AsyncSessionLocal", return_value=mock_session_ctx):
        resp = await client.get(f"/scans/{uuid.uuid4()}", headers=AUTH)
    assert resp.status_code == 404


async def test_get_scan_found(client, mock_session_ctx):
    from datetime import datetime, timezone
    fake_run = MagicMock()
    fake_run.id = uuid.uuid4()
    fake_run.org_id = uuid.UUID(_ORG_ID)
    fake_run.status = "completed"
    fake_run.mode = "full"
    fake_run.created_at = datetime.now(timezone.utc)
    fake_run.started_at = datetime.now(timezone.utc)
    fake_run.finished_at = datetime.now(timezone.utc)

    execute_mock = AsyncMock(side_effect=[
        MagicMock(scalar_one_or_none=MagicMock(return_value=fake_run)),
        MagicMock(scalar=MagicMock(return_value=5)),
    ])
    mock_session_ctx.__aenter__.return_value.execute = execute_mock

    with patch("src.api.AsyncSessionLocal", return_value=mock_session_ctx):
        resp = await client.get(f"/scans/{fake_run.id}", headers=AUTH)

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "completed"
    assert data["total_findings"] == 5


# ---------------------------------------------------------------------------
# GET /scans/{scan_run_id}/findings
# ---------------------------------------------------------------------------

async def test_get_findings_invalid_uuid(client):
    resp = await client.get("/scans/bad-uuid/findings", headers=AUTH)
    assert resp.status_code == 400


async def test_get_findings_returns_list(client, mock_session_ctx):
    from datetime import datetime, timezone

    fake_finding = MagicMock()
    fake_finding.id = uuid.uuid4()
    fake_finding.org_id = uuid.UUID(_ORG_ID)
    fake_finding.asset_id = uuid.uuid4()
    fake_finding.tool_name = "subfinder"
    fake_finding.finding_type = "subdomain"
    fake_finding.severity = None
    fake_finding.title = "subdomain: test.example.com"
    fake_finding.confidence = "low"
    fake_finding.source_count = 1
    fake_finding.fingerprint = "abc123"
    fake_finding.first_seen = datetime.now(timezone.utc)
    fake_finding.last_seen = datetime.now(timezone.utc)
    fake_finding.detail = {}

    # Endpoint now makes two execute calls: count query then data query
    fake_row = (fake_finding, "test.example.com", "domain")
    execute_mock = AsyncMock(side_effect=[
        MagicMock(scalar=MagicMock(return_value=1)),           # count query
        MagicMock(all=MagicMock(return_value=[fake_row])),     # data query
    ])
    mock_session_ctx.__aenter__.return_value.execute = execute_mock

    with patch("src.api.AsyncSessionLocal", return_value=mock_session_ctx):
        resp = await client.get(f"/scans/{uuid.uuid4()}/findings", headers=AUTH)

    assert resp.status_code == 200
    data = resp.json()
    assert data["count"] == 1
    assert data["total"] == 1
    assert data["findings"][0]["tool_name"] == "subfinder"
    assert data["findings"][0]["asset_value"] == "test.example.com"


# ---------------------------------------------------------------------------
# GET /assets
# ---------------------------------------------------------------------------

async def test_list_assets_returns_list(client, mock_session_ctx):
    from datetime import datetime, timezone

    fake_asset = MagicMock()
    fake_asset.id = uuid.uuid4()
    fake_asset.org_id = uuid.UUID(_ORG_ID)
    fake_asset.type = "domain"
    fake_asset.value = "example.com"
    fake_asset.created_at = datetime.now(timezone.utc)

    execute_mock = AsyncMock(
        return_value=MagicMock(scalars=MagicMock(return_value=MagicMock(all=MagicMock(return_value=[fake_asset]))))
    )
    mock_session_ctx.__aenter__.return_value.execute = execute_mock

    with patch("src.api.AsyncSessionLocal", return_value=mock_session_ctx):
        resp = await client.get("/assets", headers=AUTH)

    assert resp.status_code == 200
    data = resp.json()
    assert data["count"] == 1
    assert data["assets"][0]["type"] == "domain"
