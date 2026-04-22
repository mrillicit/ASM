"""Sprint 7 tests: required_tech consensus gate, finding status PATCH, status filter."""
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml
from httpx import ASGITransport, AsyncClient

from src.api import app, API_KEY

AUTH = {"X-API-Key": API_KEY}
_ORG_ID = "00000000-0000-0000-0000-000000000001"


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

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
# Test 1: required_tech_consensus — skip when below threshold
# ---------------------------------------------------------------------------

async def test_required_tech_consensus_skips_when_below_threshold():
    """Tool with required_tech_consensus=2 is skipped when only 1 tool detected tech."""
    from src.engine import _run_single_tool

    descriptor = {
        "name": "wpscan",
        "tier": 2,
        "stage": "vuln_scan",
        "execution": {"chunk_size": 200},
        "gate": {
            "required_tech": "WordPress",
            "required_tech_consensus": 2,
        },
    }

    session = AsyncMock()
    # DB query returns count=1 (only 1 distinct tool detected WordPress)
    count_result = MagicMock()
    count_result.scalar.return_value = 1
    session.execute = AsyncMock(return_value=count_result)

    scan_run_id = uuid.uuid4()
    org_id = uuid.UUID(_ORG_ID)

    result = await _run_single_tool(
        stage="vuln_scan",
        descriptor=descriptor,
        scan_run_id=scan_run_id,
        org_id=org_id,
        mode="full",
        session=session,
        targets=["https://example.com"],
    )

    assert result == 0, "Tool should be skipped (returns 0) when consensus not met"


# ---------------------------------------------------------------------------
# Test 2: required_tech_consensus — run when threshold met
# ---------------------------------------------------------------------------

async def test_required_tech_consensus_runs_when_threshold_met():
    """Tool with required_tech_consensus=2 is NOT skipped when 2 tools detected tech."""
    from src.engine import _run_single_tool

    descriptor = {
        "name": "wpscan",
        "tier": 2,
        "stage": "vuln_scan",
        "execution": {"chunk_size": 200},
        "gate": {
            "required_tech": "WordPress",
            "required_tech_consensus": 2,
        },
    }

    session = AsyncMock()
    # DB query returns count=2 (consensus threshold met)
    count_result = MagicMock()
    count_result.scalar.return_value = 2
    session.execute = AsyncMock(return_value=count_result)

    scan_run_id = uuid.uuid4()
    org_id = uuid.UUID(_ORG_ID)

    # Patch run_tool + downstream to avoid real execution
    with patch("src.engine.create_tool_execution", new_callable=AsyncMock,
               return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=5):
        result = await _run_single_tool(
            stage="vuln_scan",
            descriptor=descriptor,
            scan_run_id=scan_run_id,
            org_id=org_id,
            mode="full",
            session=session,
            targets=["https://example.com"],
        )

    assert result == 5, "Tool should run and return finding count when consensus is met"


# ---------------------------------------------------------------------------
# Test 3: required_tech single tool — backward compatible (consensus defaults to 1)
# ---------------------------------------------------------------------------

async def test_required_tech_single_tool_backward_compatible():
    """Tool with required_tech but no required_tech_consensus uses legacy tag-check logic."""
    from src.engine import _run_single_tool

    descriptor = {
        "name": "wpscan_legacy",
        "tier": 2,
        "stage": "vuln_scan",
        "execution": {"chunk_size": 200},
        "gate": {
            "required_tech": "WordPress",
            # no required_tech_consensus — defaults to 1 → backward-compatible path
        },
    }

    scan_run_id = uuid.uuid4()
    org_id = uuid.UUID(_ORG_ID)

    # --- Case A: asset has WordPress tag → tool should RUN ---
    session_with_tag = AsyncMock()
    tag_found = MagicMock()
    tag_found.scalar_one_or_none.return_value = uuid.uuid4()  # an asset id found
    session_with_tag.execute = AsyncMock(return_value=tag_found)

    with patch("src.engine.create_tool_execution", new_callable=AsyncMock,
               return_value=MagicMock(id=uuid.uuid4())), \
         patch("src.engine.complete_tool_execution", new_callable=AsyncMock), \
         patch("src.engine.run_tool", new_callable=AsyncMock, return_value=[]), \
         patch("src.engine.normalize_output", new_callable=AsyncMock, return_value=3):
        result_run = await _run_single_tool(
            stage="vuln_scan",
            descriptor=descriptor,
            scan_run_id=scan_run_id,
            org_id=org_id,
            mode="full",
            session=session_with_tag,
            targets=["https://example.com"],
        )

    assert result_run == 3, "Tool should run when asset has required_tech tag"

    # --- Case B: asset does NOT have WordPress tag → tool should SKIP ---
    session_no_tag = AsyncMock()
    tag_not_found = MagicMock()
    tag_not_found.scalar_one_or_none.return_value = None  # no matching asset
    session_no_tag.execute = AsyncMock(return_value=tag_not_found)

    result_skip = await _run_single_tool(
        stage="vuln_scan",
        descriptor=descriptor,
        scan_run_id=scan_run_id,
        org_id=org_id,
        mode="full",
        session=session_no_tag,
        targets=["https://example.com"],
    )

    assert result_skip == 0, "Tool should be skipped when asset lacks required_tech tag"


# ---------------------------------------------------------------------------
# Test 4: PATCH /findings/{id}/status — valid status update
# ---------------------------------------------------------------------------

async def test_patch_finding_status_valid(client, mock_session_ctx):
    finding_id = uuid.uuid4()
    org_id = _ORG_ID

    fake_finding = MagicMock()
    fake_finding.id = finding_id
    fake_finding.org_id = uuid.UUID(org_id)
    fake_finding.status = "open"
    fake_finding.resolved_at = None

    # update_finding_status reads the finding then commits
    select_result = MagicMock()
    select_result.scalar_one_or_none.return_value = fake_finding
    mock_session_ctx.__aenter__.return_value.execute = AsyncMock(return_value=select_result)
    mock_session_ctx.__aenter__.return_value.commit = AsyncMock()

    with patch("src.api.AsyncSessionLocal", return_value=mock_session_ctx):
        resp = await client.patch(
            f"/findings/{finding_id}/status?org_id={org_id}",
            json={"status": "resolved"},
            headers=AUTH,
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "resolved"
    assert data["id"] == str(finding_id)
    # resolved_at is set inside update_finding_status via the ORM object mutation
    assert fake_finding.resolved_at is not None


# ---------------------------------------------------------------------------
# Test 5: PATCH /findings/{id}/status — invalid status value
# ---------------------------------------------------------------------------

async def test_patch_finding_status_invalid(client, mock_session_ctx):
    finding_id = uuid.uuid4()
    org_id = _ORG_ID

    # update_finding_status raises ValueError for invalid status
    mock_session_ctx.__aenter__.return_value.execute = AsyncMock(
        side_effect=ValueError("Invalid status: invalid_value")
    )

    with patch("src.api.AsyncSessionLocal", return_value=mock_session_ctx):
        resp = await client.patch(
            f"/findings/{finding_id}/status?org_id={org_id}",
            json={"status": "invalid_value"},
            headers=AUTH,
        )

    assert resp.status_code in (400, 422)


# ---------------------------------------------------------------------------
# Test 6: PATCH /findings/{id}/status — finding not found
# ---------------------------------------------------------------------------

async def test_patch_finding_status_not_found(client, mock_session_ctx):
    random_id = uuid.uuid4()
    org_id = _ORG_ID

    # update_finding_status returns False when finding does not exist
    select_result = MagicMock()
    select_result.scalar_one_or_none.return_value = None  # not found
    mock_session_ctx.__aenter__.return_value.execute = AsyncMock(return_value=select_result)
    mock_session_ctx.__aenter__.return_value.commit = AsyncMock()

    with patch("src.api.AsyncSessionLocal", return_value=mock_session_ctx):
        resp = await client.patch(
            f"/findings/{random_id}/status?org_id={org_id}",
            json={"status": "open"},
            headers=AUTH,
        )

    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Test 7: GET /findings?status= filter
# ---------------------------------------------------------------------------

async def test_get_findings_status_filter(client, mock_session_ctx):
    org_id = _ORG_ID

    def _make_finding(status: str):
        f = MagicMock()
        f.id = uuid.uuid4()
        f.org_id = uuid.UUID(org_id)
        f.asset_id = uuid.uuid4()
        f.scan_run_id = uuid.uuid4()
        f.tool_name = "subfinder"
        f.finding_type = "subdomain"
        f.severity = "info"
        f.title = "test finding"
        f.confidence = "low"
        f.source_count = 1
        f.fingerprint = "abc"
        f.first_seen = datetime.now(timezone.utc)
        f.last_seen = datetime.now(timezone.utc)
        f.status = status
        f.resolved_at = None
        f.detail = {}
        return f

    open_findings = [_make_finding("open"), _make_finding("open")]
    resolved_findings = [_make_finding("resolved")]

    def _rows(findings):
        return [(f, "test.example.com", "domain") for f in findings]

    # Two requests: first for ?status=open, second for ?status=resolved
    # Each request makes 2 execute calls: count then data
    execute_calls = [
        # status=open count
        MagicMock(scalar=MagicMock(return_value=2)),
        # status=open data
        MagicMock(all=MagicMock(return_value=_rows(open_findings))),
        # status=resolved count
        MagicMock(scalar=MagicMock(return_value=1)),
        # status=resolved data
        MagicMock(all=MagicMock(return_value=_rows(resolved_findings))),
    ]
    mock_session_ctx.__aenter__.return_value.execute = AsyncMock(side_effect=execute_calls)

    with patch("src.api.AsyncSessionLocal", return_value=mock_session_ctx):
        resp_open = await client.get("/findings?status=open", headers=AUTH)
        resp_resolved = await client.get("/findings?status=resolved", headers=AUTH)

    assert resp_open.status_code == 200
    data_open = resp_open.json()
    assert data_open["count"] == 2, f"Expected 2 open findings, got {data_open['count']}"

    assert resp_resolved.status_code == 200
    data_resolved = resp_resolved.json()
    assert data_resolved["count"] == 1, f"Expected 1 resolved finding, got {data_resolved['count']}"


# ---------------------------------------------------------------------------
# Test 8: wpscan.yaml gate fields
# ---------------------------------------------------------------------------

def test_wpscan_yaml_gate_fields():
    """wpscan.yaml must declare gate.required_tech=WordPress and consensus=2."""
    yaml_path = Path(__file__).parent.parent / "tools" / "wpscan.yaml"
    assert yaml_path.exists(), f"wpscan.yaml not found at {yaml_path}"

    with yaml_path.open() as fh:
        descriptor = yaml.safe_load(fh)

    gate = descriptor.get("gate", {})
    assert gate.get("required_tech") == "WordPress", (
        f"Expected gate.required_tech='WordPress', got {gate.get('required_tech')!r}"
    )
    assert gate.get("required_tech_consensus") == 2, (
        f"Expected gate.required_tech_consensus=2, got {gate.get('required_tech_consensus')!r}"
    )
