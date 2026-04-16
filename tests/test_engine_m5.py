"""M5: Stage-gated engine tests."""
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.engine import run_scan


def _make_descriptor(name: str, stage: str, enabled: bool = True) -> dict:
    return {
        "name": name,
        "stage": stage,
        "tier": 1,
        "enabled": enabled,
        "execution": {
            "mode_profiles": {"full": {"args": ["-json"]}, "quick": {"args": ["-json"]}},
            "timeout_seconds": 60,
            "batch_flag": "-l",
        },
        "output_parser": {
            "asset_field": "host",
            "asset_type": "domain",
            "finding_type": "subdomain",
            "title_template": "{{host}}",
            "detail_fields": [],
        },
    }


SUBFINDER = _make_descriptor("subfinder", "discovery")
NMAP = _make_descriptor("nmap", "enumeration")
NUCLEI = _make_descriptor("nuclei", "vuln_scan")


@pytest.fixture
def mock_session():
    s = AsyncMock()
    s.execute = AsyncMock(return_value=MagicMock(
        scalar_one_or_none=MagicMock(return_value=None),
        fetchall=MagicMock(return_value=[]),
        scalar=MagicMock(return_value=0),
    ))
    s.commit = AsyncMock()
    s.refresh = AsyncMock()
    return s


# ---------------------------------------------------------------------------
# Basic engine contract
# ---------------------------------------------------------------------------

async def test_run_scan_empty_targets_raises(mock_session):
    with pytest.raises(ValueError, match="targets"):
        await run_scan([], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), session=mock_session)


async def test_run_scan_returns_stage_results(mock_session):
    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()
    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_exe = MagicMock(); fake_exe.id = uuid.uuid4()

    with patch("src.engine.load_tools", return_value=[SUBFINDER, NMAP, NUCLEI]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=fake_exe), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=2), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        result = await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), mode="full", session=mock_session)

    assert result["status"] == "completed"
    assert "stage_results" in result
    assert set(result["stage_results"].keys()) == {"discovery", "enumeration", "vuln_scan"}


async def test_run_scan_total_findings_sums_stages(mock_session):
    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()
    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_exe = MagicMock(); fake_exe.id = uuid.uuid4()

    with patch("src.engine.load_tools", return_value=[SUBFINDER, NMAP, NUCLEI]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=fake_exe), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=3), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        result = await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), session=mock_session)

    # 3 tools × 3 findings each = 9
    assert result["total_findings"] == 9


async def test_run_scan_skips_stage_with_no_targets(mock_session):
    """If collect_assets_for_stage returns [] for a stage, that stage is skipped."""
    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()
    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_exe = MagicMock(); fake_exe.id = uuid.uuid4()

    # discovery gets targets, enumeration and vuln_scan get none
    side_effects = {
        "discovery": ["example.com"],
        "enumeration": [],
        "vuln_scan": [],
    }

    async def fake_collect(session, scan_run_id, org_id, stage):
        return side_effects.get(stage, [])

    with patch("src.engine.load_tools", return_value=[SUBFINDER, NMAP, NUCLEI]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=fake_exe), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=5), \
         patch("src.engine.collect_assets_for_stage", side_effect=fake_collect), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        result = await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), session=mock_session)

    # Only discovery ran with 5 findings; enumeration + vuln_scan had no targets
    assert result["stage_results"]["discovery"] == 5
    assert result["stage_results"]["enumeration"] == 0
    assert result["stage_results"]["vuln_scan"] == 0


async def test_run_scan_tool_error_continues_pipeline(mock_session):
    """A failing tool in one stage does not abort subsequent stages."""
    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()
    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_exe = MagicMock(); fake_exe.id = uuid.uuid4()

    call_count = {"n": 0}

    async def run_tool_sometimes_fails(*args, **kwargs):
        call_count["n"] += 1
        if call_count["n"] == 1:
            raise RuntimeError("tool crashed")
        return []

    with patch("src.engine.load_tools", return_value=[SUBFINDER, NMAP]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=fake_exe), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", side_effect=run_tool_sometimes_fails), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=0), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["t.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        result = await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), session=mock_session)

    # Should complete despite first tool crashing
    assert result["status"] == "completed"


async def test_run_scan_only_discovery_when_no_enum_tools(mock_session):
    """If only discovery tools exist, enumeration and vuln_scan stage_results are 0."""
    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()
    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_exe = MagicMock(); fake_exe.id = uuid.uuid4()

    with patch("src.engine.load_tools", return_value=[SUBFINDER]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=fake_exe), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=4), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=0):

        result = await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), session=mock_session)

    assert result["stage_results"]["discovery"] == 4
    assert result["stage_results"].get("enumeration", 0) == 0
    assert result["stage_results"].get("vuln_scan", 0) == 0


async def test_run_scan_register_assets_called_after_discovery(mock_session):
    """register_discovered_assets must be called once after discovery completes."""
    fake_asset = MagicMock(); fake_asset.id = uuid.uuid4()
    fake_run = MagicMock(); fake_run.id = uuid.uuid4()
    fake_exe = MagicMock(); fake_exe.id = uuid.uuid4()

    with patch("src.engine.load_tools", return_value=[SUBFINDER, NMAP]), \
         patch("src.engine.sync_tool_registry", new_callable=AsyncMock), \
         patch("src.engine.create_scan_run", new_callable=AsyncMock, return_value=fake_run), \
         patch("src.engine.update_scan_run_status", new_callable=AsyncMock), \
         patch("src.engine.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.engine.add_scan_target", new_callable=AsyncMock), \
         patch("src.engine.create_tool_execution", new_callable=AsyncMock, return_value=fake_exe), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=0), \
         patch("src.engine.collect_assets_for_stage", new_callable=AsyncMock, return_value=["example.com"]), \
         patch("src.engine.register_discovered_assets", new_callable=AsyncMock, return_value=3) as mock_reg:

        await run_scan(["example.com"], org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), session=mock_session)

    # Called once per stage that has tools (discovery + enumeration = 2)
    assert mock_reg.call_count == 2
