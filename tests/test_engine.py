"""Tests for src/engine.py."""
import uuid
from unittest.mock import AsyncMock, MagicMock, patch
import pytest


STAGE_PATCHES = {
    "src.engine.collect_assets_for_stage": AsyncMock(return_value=["example.com"]),
    "src.engine.register_discovered_assets": AsyncMock(return_value=0),
}


@pytest.mark.asyncio
async def test_run_scan_empty_targets_raises():
    from src.engine import run_scan
    with pytest.raises(ValueError):
        await run_scan([], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), session=AsyncMock())


@pytest.mark.asyncio
async def test_run_scan_returns_summary_dict():
    from src.engine import run_scan
    mock_run = MagicMock(id=uuid.uuid4())
    mock_asset = MagicMock(id=uuid.uuid4())
    session = AsyncMock()
    session.execute = AsyncMock()
    session.commit = AsyncMock()
    with patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=mock_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=3), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):
        result = await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), mode="full", session=session)
    assert "scan_run_id" in result
    assert result["status"] == "completed"
    assert result["total_findings"] >= 3
    assert result["mode"] == "full"
    assert "example.com" in result["targets"]


@pytest.mark.asyncio
async def test_run_scan_tool_error_still_completes():
    from src.engine import run_scan
    mock_run = MagicMock(id=uuid.uuid4())
    mock_asset = MagicMock(id=uuid.uuid4())
    session = AsyncMock()
    session.execute = AsyncMock()
    session.commit = AsyncMock()
    with patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=mock_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", side_effect=Exception("subfinder crashed")), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=0), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):
        result = await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), session=session)
    assert result["status"] == "completed"


@pytest.mark.asyncio
async def test_run_scan_calls_sync_tool_registry():
    from src.engine import run_scan
    mock_run = MagicMock(id=uuid.uuid4())
    mock_asset = MagicMock(id=uuid.uuid4())
    session = AsyncMock()
    session.execute = AsyncMock()
    session.commit = AsyncMock()
    with patch("src.engine.sync_tool_registry", new_callable=AsyncMock) as mock_sync, \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=mock_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=0), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):
        await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), session=session)
    mock_sync.assert_called_once()


@pytest.mark.asyncio
async def test_run_scan_marks_status_completed():
    from src.engine import run_scan
    mock_run = MagicMock(id=uuid.uuid4())
    mock_asset = MagicMock(id=uuid.uuid4())
    session = AsyncMock()
    session.execute = AsyncMock()
    session.commit = AsyncMock()
    status_calls = []
    async def capture_status(s, rid, org_id, status, **kw):
        status_calls.append(status)
    with patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=mock_run), \
         patch("src.engine.update_scan_run_status", side_effect=capture_status), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=0), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):
        await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), session=session)
    assert "running" in status_calls
    assert "completed" in status_calls
