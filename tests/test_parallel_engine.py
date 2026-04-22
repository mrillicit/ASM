"""ARCH-6 / Sprint 5: Intra-stage parallelism and OSINT tool integration tests.

Tests that multiple tools within the same stage execute concurrently via
asyncio.gather() and that findings are correctly aggregated.
"""
import asyncio
import json
import time
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_descriptor(name: str, stage: str, asset_type: str = "domain",
                     asset_field: str = "host", finding_type: str = "subdomain",
                     chunk_size: int = 200) -> dict:
    return {
        "name": name,
        "stage": stage,
        "tier": 1,
        "enabled": True,
        "execution": {
            "chunk_size": chunk_size,
            "mode_profiles": {"full": {"args": ["-json"]}, "quick": {"args": ["-json"]}},
            "timeout_seconds": 60,
            "batch_flag": "-l",
        },
        "output_parser": {
            "type": "jsonl",
            "asset_field": asset_field,
            "asset_type": asset_type,
            "finding_type": finding_type,
            "severity": "info",
            "title_template": f"Found: {{{{{asset_field}}}}}",
            "detail_fields": [],
        },
    }


def _mock_session():
    s = AsyncMock()
    s.execute = AsyncMock(return_value=MagicMock(
        scalar_one_or_none=MagicMock(return_value=None),
        fetchall=MagicMock(return_value=[]),
        scalar=MagicMock(return_value=0),
    ))
    s.commit = AsyncMock()
    s.refresh = AsyncMock()
    return s


def _mock_asset():
    m = MagicMock()
    m.id = uuid.uuid4()
    return m


TOOL_A = _make_descriptor("tool-a", "discovery")
TOOL_B = _make_descriptor("tool-b", "discovery")
TOOL_C = _make_descriptor("tool-c", "discovery")

ORG_ID = uuid.UUID("00000000-0000-0000-0000-000000000001")


# ---------------------------------------------------------------------------
# 1. test_run_stage_calls_all_tools
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_run_stage_calls_all_tools():
    """All 3 tools in the same stage must be executed, not just the first one."""
    from src.engine import run_scan

    tool_names_called = []

    async def tracking_run_tool(descriptor, targets, scan_run_id, exec_id, session, mode):
        tool_names_called.append(descriptor["name"])
        return []

    with patch("src.engine.load_tools", return_value=[TOOL_A, TOOL_B, TOOL_C]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", side_effect=tracking_run_tool), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=0), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        await run_scan(["example.com"], org_id=ORG_ID, mode="full", session=_mock_session())

    assert "tool-a" in tool_names_called
    assert "tool-b" in tool_names_called
    assert "tool-c" in tool_names_called
    assert len(tool_names_called) == 3


# ---------------------------------------------------------------------------
# 2. test_tools_in_same_stage_run_concurrently
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_tools_in_same_stage_run_concurrently():
    """Two tools each sleeping 0.5s should finish in <1s if run concurrently.

    This test validates ARCH-6 (intra-stage parallelism via asyncio.gather).
    If the engine still runs tools sequentially, total time >= 1s and the test fails.
    """
    from src.engine import _run_stage

    slow_a = _make_descriptor("slow-a", "discovery")
    slow_b = _make_descriptor("slow-b", "discovery")

    async def slow_run_tool(descriptor, targets, scan_run_id, exec_id, session, mode):
        await asyncio.sleep(0.5)
        return []

    session = _mock_session()
    fake_exe = MagicMock()
    fake_exe.id = uuid.uuid4()

    with patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=fake_exe), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", side_effect=slow_run_tool), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=0), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        start = time.monotonic()
        await _run_stage("discovery", [slow_a, slow_b], uuid.uuid4(), ORG_ID, "full", session)
        elapsed = time.monotonic() - start

    # If concurrent: ~0.5s. If sequential: ~1.0s. Use 0.9s threshold with margin.
    # NOTE: If the parallel engine changes have not landed yet, this test will
    # fail with elapsed >= 1.0s — that is the expected "red" state for TDD.
    assert elapsed < 0.9, (
        f"Two 0.5s tools took {elapsed:.2f}s — expected <0.9s for concurrent execution"
    )


# ---------------------------------------------------------------------------
# 3. test_stage_findings_summed_correctly
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_stage_findings_summed_correctly():
    """3 tools returning different finding counts should produce the correct sum."""
    from src.engine import run_scan

    finding_counts = {"tool-a": 5, "tool-b": 3, "tool-c": 7}

    async def normalize_with_counts(raw_lines, descriptor, scan_run_id, session, **kwargs):
        return finding_counts.get(descriptor["name"], 0)

    with patch("src.engine.load_tools", return_value=[TOOL_A, TOOL_B, TOOL_C]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", side_effect=normalize_with_counts), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        result = await run_scan(
            ["example.com"], org_id=ORG_ID, mode="full", session=_mock_session(),
        )

    # All 3 tools are in the "discovery" stage, so stage_results["discovery"] == 5+3+7
    assert result["stage_results"]["discovery"] == 15
    assert result["total_findings"] == 15


# ---------------------------------------------------------------------------
# 4. test_tool_exception_does_not_block_others
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_tool_exception_does_not_block_others():
    """One tool raising an exception must not prevent other tools from completing."""
    from src.engine import run_scan

    call_log = []

    async def run_tool_with_failure(descriptor, targets, scan_run_id, exec_id, session, mode):
        name = descriptor["name"]
        if name == "tool-b":
            raise RuntimeError("tool-b exploded")
        call_log.append(name)
        return []

    with patch("src.engine.load_tools", return_value=[TOOL_A, TOOL_B, TOOL_C]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", side_effect=run_tool_with_failure), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=2), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        result = await run_scan(
            ["example.com"], org_id=ORG_ID, mode="full", session=_mock_session(),
        )

    # Scan should still complete
    assert result["status"] == "completed"
    # The non-failing tools should have run
    assert "tool-a" in call_log
    assert "tool-c" in call_log
    # tool-b failed, so only 2 tools contributed findings (2 each)
    assert result["total_findings"] == 4


# ---------------------------------------------------------------------------
# 5. test_register_discovered_assets_called_after_all_tools
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_register_discovered_assets_called_after_all_tools():
    """register_discovered_assets must be called ONCE per stage, after all tools finish."""
    from src.engine import run_scan

    # Use only discovery-stage tools so we can assert exactly 1 call
    disc_tools = [
        _make_descriptor("disc-1", "discovery"),
        _make_descriptor("disc-2", "discovery"),
        _make_descriptor("disc-3", "discovery"),
    ]

    with patch("src.engine.load_tools", return_value=disc_tools), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=1), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0) as mock_register:

        await run_scan(
            ["example.com"], org_id=ORG_ID, mode="full", session=_mock_session(),
        )

    # Only one stage (discovery) has tools, so register should be called exactly once
    assert mock_register.call_count == 1
    # Verify it was called with the "discovery" stage
    call_args = mock_register.call_args
    assert call_args[0][3] == "discovery" or call_args.kwargs.get("stage") == "discovery"


# ---------------------------------------------------------------------------
# 6. test_email_asset_type_in_normalizer
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_email_asset_type_in_normalizer():
    """A JSONL record with asset_type 'email' is correctly upserted."""
    from src.normalizer import normalize_output

    raw_lines = [json.dumps({"email": "user@example.com", "source": "hunterio"})]
    descriptor = {
        "name": "hunterio",
        "output_parser": {
            "type": "jsonl",
            "asset_field": "email",
            "asset_type": "email",
            "finding_type": "email_address",
            "severity": "info",
            "title_template": "Email found: {{email}}",
            "detail_fields": ["source"],
        },
    }

    captured_assets = []

    async def capture_upsert(session, org_id, asset_type, asset_value):
        captured_assets.append((asset_type, asset_value))
        return _mock_asset()

    session = _mock_session()
    with patch("src.normalizer.upsert_asset", side_effect=capture_upsert), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), session)

    assert count == 1
    assert len(captured_assets) == 1
    assert captured_assets[0] == ("email", "user@example.com")
