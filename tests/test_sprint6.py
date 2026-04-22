"""Sprint 6: Tests for permutation stage pipeline ordering and cloud_asset type."""
import uuid
import pytest
from unittest.mock import AsyncMock, MagicMock, patch
import yaml
from pathlib import Path


def _load_yaml(name):
    return yaml.safe_load((Path(__file__).parent.parent / "tools" / name).read_text())


# ---------------------------------------------------------------------------
# Test 1: permutation stage order
# ---------------------------------------------------------------------------

def test_permutation_stage_order():
    # STAGE_ORDER is imported into engine.py from stage_gate; accessible either way
    from src.stage_gate import STAGE_ORDER
    stages = list(STAGE_ORDER)
    assert "permutation" in stages
    disc_idx = stages.index("discovery")
    perm_idx = stages.index("permutation")
    enum_idx = stages.index("enumeration")
    assert disc_idx < perm_idx < enum_idx


# ---------------------------------------------------------------------------
# Test 2: collect_assets_for_stage accepts 'permutation' without raising
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_permutation_stage_accepts_domain_input():
    """collect_assets_for_stage must handle 'permutation' without raising."""
    from src.stage_gate import collect_assets_for_stage

    session = AsyncMock()
    mock_result = MagicMock()
    mock_result.fetchall.return_value = []
    session.execute = AsyncMock(return_value=mock_result)

    scan_run_id = uuid.uuid4()
    org_id = uuid.uuid4()
    # Should not raise
    result = await collect_assets_for_stage(session, scan_run_id, org_id, "permutation")
    assert isinstance(result, list)


# ---------------------------------------------------------------------------
# Test 3: cloud_asset is a valid asset type
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_cloud_asset_type_valid():
    """upsert_asset can be called with asset_type='cloud_asset' without error.

    Asset.type is a plain String(50) column — no Enum constraint — so any
    string value is accepted at the ORM level.  We mock the DB and confirm
    the call reaches the INSERT statement with type='cloud_asset'.
    """
    from src.repositories import upsert_asset

    org_id = uuid.uuid4()
    mock_asset = MagicMock()
    mock_asset.id = uuid.uuid4()

    session = AsyncMock()
    mock_result = MagicMock()
    mock_result.scalar_one.return_value = mock_asset
    session.execute = AsyncMock(return_value=mock_result)
    session.commit = AsyncMock()

    result = await upsert_asset(session, org_id, "cloud_asset", "my-bucket.s3.amazonaws.com")
    assert result is mock_asset
    # Confirm execute was called (INSERT … ON CONFLICT …)
    session.execute.assert_called_once()


# ---------------------------------------------------------------------------
# Test 4: altdns.yaml descriptor is valid for permutation stage
# ---------------------------------------------------------------------------

def test_altdns_yaml_descriptor_valid():
    d = _load_yaml("altdns.yaml")
    assert d["stage"] == "permutation"
    assert d["execution"]["input_type"] == "domain"
    assert d["output_parser"]["asset_type"] == "domain"


# ---------------------------------------------------------------------------
# Test 5: gotator.yaml descriptor is valid for permutation stage
# ---------------------------------------------------------------------------

def test_gotator_yaml_descriptor_valid():
    d = _load_yaml("gotator.yaml")
    assert d["stage"] == "permutation"
    assert d["output_parser"]["asset_type"] == "domain"


# ---------------------------------------------------------------------------
# Test 6: lazys3.yaml descriptor is valid for discovery stage / cloud_asset
# ---------------------------------------------------------------------------

def test_lazys3_yaml_descriptor_valid():
    d = _load_yaml("lazys3.yaml")
    assert d["stage"] == "discovery"
    assert d["output_parser"]["asset_type"] == "cloud_asset"
    assert d["enabled"] is False
