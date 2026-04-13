"""Tests for src/normalizer.py — driven by asm-tests-normalizer agent."""
import json
import uuid
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

DESCRIPTOR = {
    "name": "subfinder",
    "output_parser": {
        "asset_field": "host", "asset_type": "domain", "finding_type": "subdomain",
        "severity": "info", "title_template": "Subdomain discovered: {{host}}",
        "detail_fields": ["ip_addresses"],
    },
}


def _mock_session():
    s = AsyncMock()
    s.execute = AsyncMock()
    s.commit = AsyncMock()
    s.refresh = AsyncMock()
    return s


@pytest.mark.asyncio
async def test_skips_non_json_lines():
    from src.normalizer import normalize_output
    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock) as ua, \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock) as uf:
        count = await normalize_output(["not json", "also not json"], DESCRIPTOR, uuid.uuid4(), _mock_session())
    assert count == 0
    ua.assert_not_called()
    uf.assert_not_called()


@pytest.mark.asyncio
async def test_saves_finding_for_valid_line():
    from src.normalizer import normalize_output
    lines = [json.dumps({"host": "sub.example.com", "ip_addresses": ["1.2.3.4"]})]
    mock_asset = MagicMock(id=uuid.uuid4())
    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(lines, DESCRIPTOR, uuid.uuid4(), _mock_session())
    assert count == 1


@pytest.mark.asyncio
async def test_skips_missing_asset_field():
    from src.normalizer import normalize_output
    lines = [json.dumps({"ip": "1.2.3.4"})]  # no "host" key
    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock) as ua:
        count = await normalize_output(lines, DESCRIPTOR, uuid.uuid4(), _mock_session())
    assert count == 0
    ua.assert_not_called()


@pytest.mark.asyncio
async def test_title_rendered_from_template():
    from src.normalizer import normalize_output
    lines = [json.dumps({"host": "api.example.com"})]
    mock_asset = MagicMock(id=uuid.uuid4())
    captured = {}

    async def capture_finding(**kwargs):
        captured["title"] = kwargs.get("title")
        return MagicMock()

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.normalizer.upsert_finding", side_effect=capture_finding):
        await normalize_output(lines, DESCRIPTOR, uuid.uuid4(), _mock_session())
    assert captured["title"] == "Subdomain discovered: api.example.com"


@pytest.mark.asyncio
async def test_multiple_lines_correct_count():
    from src.normalizer import normalize_output
    lines = [json.dumps({"host": f"sub{i}.example.com"}) for i in range(5)]
    mock_asset = MagicMock(id=uuid.uuid4())
    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(lines, DESCRIPTOR, uuid.uuid4(), _mock_session())
    assert count == 5


@pytest.mark.asyncio
async def test_mixed_valid_and_invalid_lines():
    from src.normalizer import normalize_output
    lines = ["invalid", json.dumps({"host": "ok.example.com"}), "also invalid"]
    mock_asset = MagicMock(id=uuid.uuid4())
    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(lines, DESCRIPTOR, uuid.uuid4(), _mock_session())
    assert count == 1


NUCLEI_DESCRIPTOR = {
    "name": "nuclei",
    "output_parser": {
        "asset_field": "host",
        "asset_type": "domain",
        "finding_type": "vulnerability",
        "severity": "info",
        "title_template": "[{{severity}}] {{name}} on {{host}}",
        "detail_fields": ["template-id", "matcher-name"],
    },
}


@pytest.mark.asyncio
async def test_severity_stored_from_record_not_descriptor_default():
    """nuclei per-record severity must override the descriptor's default severity."""
    from src.normalizer import normalize_output

    line = json.dumps({
        "host": "example.com",
        "template-id": "cve-2024-001",
        "name": "CVE-001",
        "info": {"severity": "critical"},
    })
    captured = {}

    async def fake_upsert(**kwargs):
        captured["severity"] = kwargs.get("severity")
        m = MagicMock()
        m.source_count = 1
        m.confidence = "low"
        m.id = uuid.uuid4()
        return m

    mock_asset = MagicMock(id=uuid.uuid4())
    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.normalizer.upsert_finding", side_effect=fake_upsert):
        count = await normalize_output([line], NUCLEI_DESCRIPTOR, uuid.uuid4(), _mock_session())

    assert count == 1
    assert captured["severity"] == "critical", f"Expected 'critical', got {captured['severity']!r}"


@pytest.mark.asyncio
async def test_severity_falls_back_to_descriptor_default():
    """When record has no severity field, fall back to descriptor default."""
    from src.normalizer import normalize_output

    line = json.dumps({"host": "example.com"})
    captured = {}

    async def fake_upsert(**kwargs):
        captured["severity"] = kwargs.get("severity")
        m = MagicMock()
        m.source_count = 1
        m.confidence = "low"
        m.id = uuid.uuid4()
        return m

    mock_asset = MagicMock(id=uuid.uuid4())
    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.normalizer.upsert_finding", side_effect=fake_upsert):
        count = await normalize_output([line], DESCRIPTOR, uuid.uuid4(), _mock_session())

    assert count == 1
    assert captured["severity"] == "info"


@pytest.mark.asyncio
async def test_nuclei_different_template_ids_get_different_fingerprints():
    """Two nuclei findings with different template-ids on same host → different fingerprints."""
    from src.normalizer import normalize_output

    line1 = json.dumps({"host": "example.com", "template-id": "codeigniter-env",
                        "name": "Codeigniter env", "info": {"severity": "high"}})
    line2 = json.dumps({"host": "example.com", "template-id": "laravel-env",
                        "name": "Laravel env", "info": {"severity": "high"}})
    fingerprints = []

    async def fake_upsert(**kwargs):
        fingerprints.append(kwargs["fingerprint"])
        m = MagicMock()
        m.source_count = 1
        m.confidence = "low"
        m.id = uuid.uuid4()
        return m

    mock_asset = MagicMock(id=uuid.uuid4())
    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.normalizer.upsert_finding", side_effect=fake_upsert):
        count = await normalize_output([line1, line2], NUCLEI_DESCRIPTOR, uuid.uuid4(), _mock_session())

    assert count == 2
    assert fingerprints[0] != fingerprints[1], "Different template-ids must produce different fingerprints"


@pytest.mark.asyncio
async def test_nuclei_same_template_id_same_fingerprint():
    """Same template-id on same host → same fingerprint (correct re-scan dedup)."""
    from src.normalizer import normalize_output

    line1 = json.dumps({"host": "example.com", "template-id": "cve-2024-001",
                        "name": "CVE", "info": {"severity": "critical"}})
    line2 = json.dumps({"host": "example.com", "template-id": "cve-2024-001",
                        "name": "CVE", "info": {"severity": "critical"}})
    fingerprints = []

    async def fake_upsert(**kwargs):
        fingerprints.append(kwargs["fingerprint"])
        m = MagicMock()
        m.source_count = 1
        m.confidence = "low"
        m.id = uuid.uuid4()
        return m

    mock_asset = MagicMock(id=uuid.uuid4())
    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.normalizer.upsert_finding", side_effect=fake_upsert):
        await normalize_output([line1, line2], NUCLEI_DESCRIPTOR, uuid.uuid4(), _mock_session())

    assert fingerprints[0] == fingerprints[1], "Same template-id must produce identical fingerprints"


@pytest.mark.asyncio
async def test_subfinder_no_template_id_deduplicates():
    """subfinder findings (no template-id) still get same fingerprint → backward compat."""
    from src.normalizer import normalize_output

    line1 = json.dumps({"host": "sub.example.com", "ip_addresses": ["1.2.3.4"]})
    line2 = json.dumps({"host": "sub.example.com", "ip_addresses": ["1.2.3.4"]})
    fingerprints = []

    async def fake_upsert(**kwargs):
        fingerprints.append(kwargs["fingerprint"])
        m = MagicMock()
        m.source_count = 1
        m.confidence = "low"
        m.id = uuid.uuid4()
        return m

    mock_asset = MagicMock(id=uuid.uuid4())
    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=mock_asset), \
         patch("src.normalizer.upsert_finding", side_effect=fake_upsert):
        await normalize_output([line1, line2], DESCRIPTOR, uuid.uuid4(), _mock_session())

    assert fingerprints[0] == fingerprints[1], "subfinder same host must still dedup correctly"
