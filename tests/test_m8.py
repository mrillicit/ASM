"""M8: Tool registry endpoints (GET /tools, PATCH /tools/{name})."""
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


def make_tool(name="subfinder", stage="discovery", enabled=True):
    t = MagicMock()
    t.name = name
    t.stage = stage
    t.version = "2.6.3"
    t.enabled = enabled
    return t


# ---------------------------------------------------------------------------
# GET /tools
# ---------------------------------------------------------------------------

async def test_list_tools_returns_list(client):
    tools = [make_tool("subfinder"), make_tool("nmap", "enumeration"), make_tool("nuclei", "vuln_scan")]
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        execute=AsyncMock(
            return_value=MagicMock(scalars=MagicMock(return_value=MagicMock(all=MagicMock(return_value=tools))))
        )
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get("/tools", headers=AUTH)

    assert resp.status_code == 200
    data = resp.json()
    assert data["count"] == 3
    names = [t["name"] for t in data["tools"]]
    assert "subfinder" in names
    assert "nuclei" in names


async def test_list_tools_no_auth(client):
    resp = await client.get("/tools")
    assert resp.status_code == 401


async def test_list_tools_empty(client):
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        execute=AsyncMock(
            return_value=MagicMock(scalars=MagicMock(return_value=MagicMock(all=MagicMock(return_value=[]))))
        )
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get("/tools", headers=AUTH)

    assert resp.status_code == 200
    assert resp.json()["count"] == 0


async def test_list_tools_includes_enabled_field(client):
    tools = [make_tool("subfinder", enabled=False)]
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=AsyncMock(
        execute=AsyncMock(
            return_value=MagicMock(scalars=MagicMock(return_value=MagicMock(all=MagicMock(return_value=tools))))
        )
    ))
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.get("/tools", headers=AUTH)

    data = resp.json()
    assert data["tools"][0]["enabled"] is False


# ---------------------------------------------------------------------------
# PATCH /tools/{name}
# ---------------------------------------------------------------------------

async def test_patch_tool_disable(client):
    tool = make_tool("subfinder", enabled=True)
    mock_session = AsyncMock()
    mock_session.execute = AsyncMock(
        side_effect=[
            MagicMock(scalar_one_or_none=MagicMock(return_value=tool)),
            MagicMock(),
        ]
    )
    mock_session.commit = AsyncMock()
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=mock_session)
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.patch("/tools/subfinder", json={"enabled": False}, headers=AUTH)

    assert resp.status_code == 200
    data = resp.json()
    assert data["name"] == "subfinder"
    assert data["enabled"] is False


async def test_patch_tool_enable(client):
    tool = make_tool("nmap", enabled=False)
    mock_session = AsyncMock()
    mock_session.execute = AsyncMock(
        side_effect=[
            MagicMock(scalar_one_or_none=MagicMock(return_value=tool)),
            MagicMock(),
        ]
    )
    mock_session.commit = AsyncMock()
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=mock_session)
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.patch("/tools/nmap", json={"enabled": True}, headers=AUTH)

    assert resp.status_code == 200
    assert resp.json()["enabled"] is True


async def test_patch_tool_not_found(client):
    mock_session = AsyncMock()
    mock_session.execute = AsyncMock(
        return_value=MagicMock(scalar_one_or_none=MagicMock(return_value=None))
    )
    mock_ctx = MagicMock()
    mock_ctx.__aenter__ = AsyncMock(return_value=mock_session)
    mock_ctx.__aexit__ = AsyncMock(return_value=False)

    with patch("src.api.AsyncSessionLocal", return_value=mock_ctx):
        resp = await client.patch("/tools/nonexistent", json={"enabled": False}, headers=AUTH)

    assert resp.status_code == 404


async def test_patch_tool_no_auth(client):
    resp = await client.patch("/tools/subfinder", json={"enabled": False})
    assert resp.status_code == 401


async def test_patch_tool_missing_body(client):
    resp = await client.patch("/tools/subfinder", json={}, headers=AUTH)
    assert resp.status_code == 422
