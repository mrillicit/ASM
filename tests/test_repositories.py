"""Tests for src/repositories.py — driven by asm-tests-repos agent."""
import hashlib
import uuid
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

from src.repositories import build_fingerprint, _confidence


def test_build_fingerprint_is_sha256():
    fp = build_fingerprint("subfinder", "example.com", "subdomain")
    expected = hashlib.sha256("subfinder:example.com:subdomain".encode()).hexdigest()
    assert fp == expected


def test_build_fingerprint_empty_extra_backward_compatible():
    """Tools without template-id (e.g. subfinder) must get identical hash to old 3-arg call."""
    fp_default  = build_fingerprint("subfinder", "example.com", "subdomain")
    fp_explicit = build_fingerprint("subfinder", "example.com", "subdomain", template_id="", matcher_name="")
    assert fp_default == fp_explicit


def test_build_fingerprint_differs_by_template_id():
    fp1 = build_fingerprint("nuclei", "example.com", "vulnerability", template_id="cve-2024-001")
    fp2 = build_fingerprint("nuclei", "example.com", "vulnerability", template_id="cve-2024-002")
    assert fp1 != fp2


def test_build_fingerprint_stable_with_same_template_id():
    fp1 = build_fingerprint("nuclei", "example.com", "vulnerability", template_id="cve-2024-001")
    fp2 = build_fingerprint("nuclei", "example.com", "vulnerability", template_id="cve-2024-001")
    assert fp1 == fp2


def test_build_fingerprint_differs_by_matcher_name():
    fp1 = build_fingerprint("nuclei", "example.com", "vulnerability", template_id="tmpl", matcher_name="matcher-a")
    fp2 = build_fingerprint("nuclei", "example.com", "vulnerability", template_id="tmpl", matcher_name="matcher-b")
    assert fp1 != fp2


def test_build_fingerprint_template_id_changes_hash():
    fp_without = build_fingerprint("nuclei", "example.com", "vulnerability")
    fp_with    = build_fingerprint("nuclei", "example.com", "vulnerability", template_id="some-template")
    assert fp_without != fp_with

def test_build_fingerprint_stable():
    assert build_fingerprint("subfinder", "example.com", "subdomain") == \
           build_fingerprint("subfinder", "example.com", "subdomain")

def test_build_fingerprint_excludes_scan_run_id():
    fp1 = build_fingerprint("subfinder", "example.com", "subdomain")
    fp2 = build_fingerprint("subfinder", "example.com", "subdomain")
    assert fp1 == fp2  # scan_run_id is NOT part of fingerprint

def test_build_fingerprint_differs_by_tool():
    assert build_fingerprint("subfinder", "example.com", "subdomain") != \
           build_fingerprint("amass", "example.com", "subdomain")

def test_build_fingerprint_differs_by_asset():
    assert build_fingerprint("subfinder", "a.com", "subdomain") != \
           build_fingerprint("subfinder", "b.com", "subdomain")

def test_confidence_low():
    assert _confidence(1) == "low"

def test_confidence_medium_two():
    assert _confidence(2) == "medium"

def test_confidence_medium_three():
    assert _confidence(3) == "medium"

def test_confidence_high_four():
    assert _confidence(4) == "high"

def test_confidence_high_many():
    assert _confidence(100) == "high"


@pytest.mark.asyncio
async def test_upsert_asset_executes_and_commits(async_session):
    mock_asset = MagicMock(id=uuid.uuid4(), value="example.com", type="domain")
    mock_result = MagicMock()
    mock_result.scalar_one.return_value = mock_asset
    async_session.execute = AsyncMock(return_value=mock_result)
    with patch("src.repositories.pg_insert") as mock_insert:
        mock_chain = MagicMock()
        mock_insert.return_value.values.return_value \
            .on_conflict_do_update.return_value \
            .returning.return_value = mock_chain
        from src.repositories import upsert_asset
        result = await upsert_asset(async_session, org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), type_="domain", value="example.com")
    async_session.execute.assert_called_once()
    async_session.commit.assert_not_called()  # commit moved to caller (engine after normalize_output)
    assert result == mock_asset


@pytest.mark.asyncio
async def test_create_scan_run_adds_and_commits(async_session):
    from src.repositories import create_scan_run
    from src.models import ScanRun
    result = await create_scan_run(async_session, org_id=uuid.UUID("00000000-0000-0000-0000-000000000001"), mode="full")
    async_session.add.assert_called_once()
    async_session.commit.assert_called_once()
