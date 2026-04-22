"""M5: Stage gate logic tests."""
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.stage_gate import (
    STAGE_ORDER,
    collect_assets_for_stage,
    group_tools_by_stage,
    register_discovered_assets,
    stages_before,
)


# ---------------------------------------------------------------------------
# STAGE_ORDER
# ---------------------------------------------------------------------------

def test_stage_order_is_four_stages():
    assert STAGE_ORDER == ["discovery", "permutation", "enumeration", "vuln_scan"]


def test_stages_before_discovery():
    assert stages_before("discovery") == []


def test_stages_before_enumeration():
    assert stages_before("enumeration") == ["discovery", "permutation"]


def test_stages_before_vuln_scan():
    assert stages_before("vuln_scan") == ["discovery", "permutation", "enumeration"]


def test_stages_before_unknown():
    assert stages_before("nonexistent") == []


# ---------------------------------------------------------------------------
# group_tools_by_stage
# ---------------------------------------------------------------------------

def test_group_tools_by_stage_basic():
    tools = [
        {"name": "subfinder", "stage": "discovery"},
        {"name": "nmap", "stage": "enumeration"},
        {"name": "nuclei", "stage": "vuln_scan"},
    ]
    result = group_tools_by_stage(tools)
    assert len(result["discovery"]) == 1
    assert result["discovery"][0]["name"] == "subfinder"
    assert result["enumeration"][0]["name"] == "nmap"
    assert result["vuln_scan"][0]["name"] == "nuclei"


def test_group_tools_multiple_tools_same_stage():
    tools = [
        {"name": "subfinder", "stage": "discovery"},
        {"name": "amass", "stage": "discovery"},
        {"name": "nuclei", "stage": "vuln_scan"},
    ]
    result = group_tools_by_stage(tools)
    assert len(result["discovery"]) == 2
    assert len(result["vuln_scan"]) == 1
    assert result["enumeration"] == []


def test_group_tools_empty():
    result = group_tools_by_stage([])
    assert result == {"discovery": [], "permutation": [], "enumeration": [], "vuln_scan": []}


def test_group_tools_preserves_stage_order_keys():
    tools = [{"name": "nuclei", "stage": "vuln_scan"}]
    result = group_tools_by_stage(tools)
    assert list(result.keys()) == STAGE_ORDER


def test_group_tools_unknown_stage_still_grouped():
    tools = [{"name": "mytool", "stage": "custom_stage"}]
    result = group_tools_by_stage(tools)
    assert "custom_stage" in result
    assert result["custom_stage"][0]["name"] == "mytool"


# ---------------------------------------------------------------------------
# collect_assets_for_stage
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_collect_assets_discovery_returns_seeds():
    session = AsyncMock()
    scan_run_id = uuid.uuid4()

    mock_result = MagicMock()
    mock_result.fetchall.return_value = [("example.com",), ("sub.example.com",)]
    session.execute = AsyncMock(return_value=mock_result)

    targets = await collect_assets_for_stage(session, scan_run_id, uuid.UUID("00000000-0000-0000-0000-000000000001"), "discovery")
    assert targets == ["example.com", "sub.example.com"]
    session.execute.assert_called_once()


@pytest.mark.asyncio
async def test_collect_assets_enumeration_returns_domains():
    session = AsyncMock()
    scan_run_id = uuid.uuid4()

    mock_result = MagicMock()
    mock_result.fetchall.return_value = [
        ("api.example.com", "domain"),
        ("www.example.com", "domain"),
        ("http://www.example.com", "url"),
    ]
    session.execute = AsyncMock(return_value=mock_result)

    targets = await collect_assets_for_stage(session, scan_run_id, uuid.UUID("00000000-0000-0000-0000-000000000001"), "enumeration")
    assert "api.example.com" in targets
    # domains promoted to http:// URLs for URL-input tools
    assert "http://api.example.com" in targets
    assert "http://www.example.com" in targets


@pytest.mark.asyncio
async def test_collect_assets_vuln_scan_uses_confirmed_urls_only():
    """vuln_scan targets = only url-type assets (pd-httpx confirmed services), not raw domains/IPs."""
    session = AsyncMock()
    scan_run_id = uuid.uuid4()

    mock_result = MagicMock()
    # Only url-type assets are returned — pd-httpx confirmed HTTP services
    mock_result.fetchall.return_value = [
        ("https://example.com",),
        ("https://sub.example.com",),
        ("https://example.com/api/v1/users",),  # deep path — should be excluded
    ]
    session.execute = AsyncMock(return_value=mock_result)

    targets = await collect_assets_for_stage(session, scan_run_id, uuid.UUID("00000000-0000-0000-0000-000000000001"), "vuln_scan")
    # Root URLs included
    assert "https://example.com" in targets
    assert "https://sub.example.com" in targets
    # Deep katana crawl paths excluded
    assert "https://example.com/api/v1/users" not in targets


@pytest.mark.asyncio
async def test_collect_assets_unknown_stage_returns_empty():
    session = AsyncMock()
    scan_run_id = uuid.uuid4()

    targets = await collect_assets_for_stage(session, scan_run_id, uuid.UUID("00000000-0000-0000-0000-000000000001"), "nonexistent")
    assert targets == []
    session.execute.assert_not_called()


# ---------------------------------------------------------------------------
# register_discovered_assets
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_register_discovered_assets_discovery_stage():
    session = AsyncMock()
    scan_run_id = uuid.uuid4()
    asset_id = uuid.uuid4()

    # First execute: domain assets from findings
    domain_result = MagicMock()
    domain_result.fetchall.return_value = [(asset_id, "sub.example.com", "domain")]
    # Second execute: IP promotion query (no IPs in this test)
    ip_result = MagicMock()
    ip_result.fetchall.return_value = []
    # Third execute: ScanTarget check (scalar_one_or_none returns None = not yet added)
    session.execute = AsyncMock(side_effect=[domain_result, ip_result])

    with patch("src.stage_gate.add_scan_target", new_callable=AsyncMock) as mock_add:
        count = await register_discovered_assets(session, scan_run_id, uuid.UUID("00000000-0000-0000-0000-000000000001"), "discovery")

    assert count == 1
    mock_add.assert_called_once_with(session, scan_run_id, asset_id, origin="discovered")


@pytest.mark.asyncio
async def test_register_discovered_assets_vuln_scan_skipped():
    """vuln_scan is the last stage — nothing to register after it."""
    session = AsyncMock()
    count = await register_discovered_assets(session, uuid.uuid4(), uuid.UUID("00000000-0000-0000-0000-000000000001"), "vuln_scan")
    assert count == 0
    session.execute.assert_not_called()


@pytest.mark.asyncio
async def test_register_discovered_assets_no_new_assets():
    session = AsyncMock()
    mock_result = MagicMock()
    mock_result.fetchall.return_value = []
    session.execute = AsyncMock(return_value=mock_result)

    with patch("src.stage_gate.add_scan_target", new_callable=AsyncMock) as mock_add:
        count = await register_discovered_assets(session, uuid.uuid4(), uuid.UUID("00000000-0000-0000-0000-000000000001"), "enumeration")

    assert count == 0
    mock_add.assert_not_called()
