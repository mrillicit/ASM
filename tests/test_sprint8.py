"""Sprint 8 tests: scan progress endpoint, intra-stage parallelism, chunk sizes."""
import asyncio
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml
from httpx import ASGITransport, AsyncClient

from src.api import app, API_KEY

AUTH = {"X-API-Key": API_KEY}
_ORG_ID = "00000000-0000-0000-0000-000000000001"
_SCAN_ID = str(uuid.uuid4())


# ---------------------------------------------------------------------------
# GET /scans/{id}/progress
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_get_scan_progress_returns_per_stage_counts():
    """Progress endpoint returns stage-level tool completion breakdown."""
    scan_run_mock = MagicMock()
    scan_run_mock.status = "running"

    # Simulated ToolExecution aggregate rows: (stage, status, count)
    exec_rows = [
        ("discovery", "completed", 2),
        ("discovery", "running", 1),
        ("enumeration", "pending", 3),
    ]

    mock_exec_result = MagicMock()
    mock_exec_result.all.return_value = exec_rows

    mock_scan_result = MagicMock()
    mock_scan_result.scalar_one_or_none.return_value = scan_run_mock

    session_mock = AsyncMock()
    session_mock.execute = AsyncMock(side_effect=[mock_scan_result, mock_exec_result])

    with (
        patch("src.api.AsyncSessionLocal") as mock_factory,
        patch("src.api.arq.create_pool", new_callable=AsyncMock),
    ):
        mock_ctx = MagicMock()
        mock_ctx.__aenter__ = AsyncMock(return_value=session_mock)
        mock_ctx.__aexit__ = AsyncMock(return_value=False)
        mock_factory.return_value = mock_ctx

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            resp = await client.get(
                f"/scans/{_SCAN_ID}/progress?org_id={_ORG_ID}",
                headers=AUTH,
            )

    assert resp.status_code == 200
    body = resp.json()
    assert body["scan_run_id"] == _SCAN_ID
    assert body["status"] == "running"
    stages = {s["stage"]: s for s in body["stages"]}
    assert stages["discovery"]["completed"] == 2
    assert stages["discovery"]["running"] == 1
    assert stages["discovery"]["done"] == 2  # completed + skipped + errored
    assert stages["enumeration"]["pending"] == 3


@pytest.mark.asyncio
async def test_get_scan_progress_404_unknown_scan():
    """Progress endpoint returns 404 for unknown scan_id."""
    mock_scan_result = MagicMock()
    mock_scan_result.scalar_one_or_none.return_value = None

    session_mock = AsyncMock()
    session_mock.execute = AsyncMock(return_value=mock_scan_result)

    with (
        patch("src.api.AsyncSessionLocal") as mock_factory,
        patch("src.api.arq.create_pool", new_callable=AsyncMock),
    ):
        mock_ctx = MagicMock()
        mock_ctx.__aenter__ = AsyncMock(return_value=session_mock)
        mock_ctx.__aexit__ = AsyncMock(return_value=False)
        mock_factory.return_value = mock_ctx

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            resp = await client.get(
                f"/scans/{uuid.uuid4()}/progress",
                headers=AUTH,
            )

    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Intra-stage parallelism
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_run_stage_executes_tools_concurrently():
    """Two tools in the same stage run concurrently via asyncio.gather."""
    from src.engine import _run_stage

    call_times: list[float] = []

    async def fake_run_single_tool(*args, **kwargs):
        call_times.append(asyncio.get_event_loop().time())
        await asyncio.sleep(0.05)
        return 1

    tools = [
        {"name": "tool_a", "stage": "discovery"},
        {"name": "tool_b", "stage": "discovery"},
    ]

    session = AsyncMock()
    mock_result = MagicMock()
    mock_result.fetchall.return_value = [("example.com",)]
    session.execute = AsyncMock(return_value=mock_result)

    with (
        patch("src.engine._run_single_tool", side_effect=fake_run_single_tool),
        patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]),
        patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0),
    ):
        import time
        start = time.monotonic()
        result = await _run_stage("discovery", tools, uuid.uuid4(), uuid.uuid4(), "full", session)
        elapsed = time.monotonic() - start

    assert result == 2
    # If run sequentially would take ~0.1s; concurrently ~0.05s
    assert elapsed < 0.09, f"Tools ran sequentially (elapsed={elapsed:.3f}s)"


@pytest.mark.asyncio
async def test_depends_on_tool_waits_for_dependency():
    """A tool with depends_on waits for its dependency before starting."""
    from src.engine import _run_stage

    order: list[str] = []

    async def fake_run_single_tool(stage, descriptor, *args, ready_events=None, **kwargs):
        name = descriptor["name"]
        if ready_events and name == "tool_b":
            # tool_b waits on tool_a via depends_on mechanism
            await ready_events.get("tool_a", asyncio.Event()).wait()
        order.append(name)
        if ready_events and name in ready_events:
            ready_events[name].set()
        await asyncio.sleep(0.01)
        return 1

    tools = [
        {"name": "tool_a", "stage": "discovery"},
        {"name": "tool_b", "stage": "discovery", "depends_on": "tool_a"},
    ]

    with (
        patch("src.engine._run_single_tool", side_effect=fake_run_single_tool),
        patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]),
        patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0),
    ):
        session = AsyncMock()
        await _run_stage("discovery", tools, uuid.uuid4(), uuid.uuid4(), "full", session)

    # tool_a must appear before tool_b
    assert order.index("tool_a") < order.index("tool_b")


# ---------------------------------------------------------------------------
# Chunk size audit
# ---------------------------------------------------------------------------

def test_nmap_chunk_size_lte_50():
    """nmap chunk_size must be ≤ 50 to avoid OOM in worker containers."""
    path = "tools/nmap.yaml"
    with open(path) as f:
        descriptor = yaml.safe_load(f)
    chunk_size = descriptor.get("execution", {}).get("chunk_size", 200)
    assert chunk_size <= 50, f"nmap chunk_size={chunk_size} exceeds 50"


def test_wpscan_chunk_size_lte_25():
    """wpscan chunk_size must be ≤ 25 (slow per-URL tool)."""
    path = "tools/wpscan.yaml"
    with open(path) as f:
        descriptor = yaml.safe_load(f)
    chunk_size = descriptor.get("execution", {}).get("chunk_size", 200)
    assert chunk_size <= 25, f"wpscan chunk_size={chunk_size} exceeds 25"
