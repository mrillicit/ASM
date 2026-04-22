"""Sprint 2: Tests for new normalizer output formats (json_object, nested_json, lines)
and regression tests for existing formats (json_array / jsonl, xml).
"""
import json
import uuid
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mock_session():
    s = AsyncMock()
    s.execute = AsyncMock()
    s.commit = AsyncMock()
    s.refresh = AsyncMock()
    return s


def _mock_asset():
    m = MagicMock()
    m.id = uuid.uuid4()
    return m


def _descriptor(output_format, data_path=None, asset_field="host",
                line_field=None, asset_type="domain"):
    parser = {
        "type": output_format,
        "asset_field": asset_field,
        "asset_type": asset_type,
        "finding_type": "subdomain",
        "severity": "info",
        "title_template": f"Found: {{{{{asset_field}}}}}",
        "detail_fields": [],
    }
    if data_path:
        parser["data_path"] = data_path
    if line_field:
        parser["line_field"] = line_field
    return {"name": "test-tool", "output_parser": parser}


# ---------------------------------------------------------------------------
# json_object format
# ---------------------------------------------------------------------------

async def test_json_object_format_processes_single_dict():
    """A single JSON object response is treated as one finding."""
    from src.normalizer import normalize_output
    raw_lines = [json.dumps({"host": "example.com", "port": 443})]
    descriptor = _descriptor("json_object")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 1


async def test_json_object_empty_returns_zero():
    """Invalid or empty JSON for json_object format returns 0 findings."""
    from src.normalizer import normalize_output

    for bad_input in [[""], ["not valid json"], []]:
        descriptor = _descriptor("json_object")
        with patch("src.normalizer.upsert_asset", new_callable=AsyncMock) as ua:
            count = await normalize_output(bad_input, descriptor, uuid.uuid4(), _mock_session())
        assert count == 0, f"Expected 0 for input {bad_input!r}, got {count}"
        ua.assert_not_called()


# ---------------------------------------------------------------------------
# nested_json format
# ---------------------------------------------------------------------------

async def test_nested_json_extracts_via_data_path():
    """Items nested at data_path 'data.results' are all extracted as findings."""
    from src.normalizer import normalize_output
    payload = {"data": {"results": [{"host": "a.example.com"}, {"host": "b.example.com"}]}}
    raw_lines = [json.dumps(payload)]
    descriptor = _descriptor("nested_json", data_path="data.results")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 2


async def test_nested_json_missing_path_returns_zero():
    """When data_path points to a non-existent key, returns 0 gracefully."""
    from src.normalizer import normalize_output
    payload = {"data": {"other_key": []}}
    raw_lines = [json.dumps(payload)]
    descriptor = _descriptor("nested_json", data_path="data.results")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock) as ua:
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 0
    ua.assert_not_called()


# ---------------------------------------------------------------------------
# lines format
# ---------------------------------------------------------------------------

async def test_lines_format_one_host_per_line():
    """Three non-empty lines produce three findings."""
    from src.normalizer import normalize_output
    raw_lines = ["host1.example.com", "host2.example.com", "host3.example.com"]
    descriptor = _descriptor("lines")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 3


async def test_lines_skips_empty_lines():
    """Blank lines in the lines format are ignored."""
    from src.normalizer import normalize_output
    raw_lines = ["host1.example.com", "", "   ", "host2.example.com"]
    descriptor = _descriptor("lines")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 2


async def test_lines_skips_comment_lines():
    """Lines starting with '#' in the lines format are ignored."""
    from src.normalizer import normalize_output
    raw_lines = ["# this is a comment", "host1.example.com", "#another comment", "host2.example.com"]
    descriptor = _descriptor("lines")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 2


async def test_lines_custom_line_field():
    """When line_field='domain', each line maps to record[domain]=<value>."""
    from src.normalizer import normalize_output
    raw_lines = ["alpha.example.com", "beta.example.com"]
    descriptor = _descriptor("lines", asset_field="domain", line_field="domain")

    captured_assets = []

    async def capture_asset(session, org_id, asset_type, asset_value):
        captured_assets.append(asset_value)
        return _mock_asset()

    with patch("src.normalizer.upsert_asset", side_effect=capture_asset), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 2
    assert "alpha.example.com" in captured_assets
    assert "beta.example.com" in captured_assets


# ---------------------------------------------------------------------------
# json_array format (e.g. snallygaster — entire stdout is one JSON array)
# ---------------------------------------------------------------------------

async def test_json_array_single_line_array():
    """json_array: entire stdout is a single-line JSON array → correct finding count."""
    from src.normalizer import normalize_output
    payload = [{"host": "a.example.com"}, {"host": "b.example.com"}, {"host": "c.example.com"}]
    raw_lines = [json.dumps(payload)]   # one line containing the full array
    descriptor = _descriptor("json_array")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 3


async def test_json_array_multiline_pretty_printed():
    """json_array: pretty-printed array split across multiple lines parses correctly."""
    from src.normalizer import normalize_output
    import json as _json
    payload = [{"host": "x.example.com"}, {"host": "y.example.com"}]
    raw_lines = _json.dumps(payload, indent=2).splitlines()
    descriptor = _descriptor("json_array")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 2


async def test_json_array_empty_returns_zero():
    """json_array: empty array [] returns 0 findings without error."""
    from src.normalizer import normalize_output
    raw_lines = ["[]"]
    descriptor = _descriptor("json_array")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock) as ua:
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 0
    ua.assert_not_called()


async def test_json_array_per_target_multiple_lines():
    """json_array: per-target runs produce one JSON array per line (snallygaster pattern).
    All arrays must be flattened and all items saved as findings.
    """
    from src.normalizer import normalize_output
    # snallygaster run against 3 targets: 2 with findings, 1 empty
    raw_lines = [
        json.dumps([{"host": "a.example.com"}, {"host": "b.example.com"}]),
        json.dumps([]),
        json.dumps([{"host": "c.example.com"}]),
    ]
    descriptor = _descriptor("json_array")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 3


async def test_json_array_per_target_mixed_with_empty_lines():
    """json_array: empty lines between per-target results are ignored."""
    from src.normalizer import normalize_output
    raw_lines = [
        json.dumps([{"host": "x.example.com"}]),
        "",
        json.dumps([{"host": "y.example.com"}, {"host": "z.example.com"}]),
    ]
    descriptor = _descriptor("json_array")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 3


# ---------------------------------------------------------------------------
# Regression: json_array (jsonl) still works
# ---------------------------------------------------------------------------

async def test_json_array_still_works():
    """Regression: the original jsonl/json_array format still produces correct findings."""
    from src.normalizer import normalize_output
    raw_lines = [
        json.dumps({"host": "sub1.example.com"}),
        json.dumps({"host": "sub2.example.com"}),
    ]
    descriptor = _descriptor("jsonl")

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 2


# ---------------------------------------------------------------------------
# Regression: XML (nmap) format still works
# ---------------------------------------------------------------------------

async def test_xml_format_still_works():
    """Regression: nmap XML output_format='xml' still parses open ports correctly."""
    from src.normalizer import normalize_output

    nmap_xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.18"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
</nmaprun>"""

    raw_lines = nmap_xml.splitlines()
    descriptor = {
        "name": "nmap",
        "output_parser": {
            "type": "xml",
            "asset_field": "address",
            "asset_type": "ip",
            "finding_type": "open_port",
            "severity": "info",
            "title_template": "Open port {{portid}} on {{address}}",
            "detail_fields": ["portid", "protocol", "service_name"],
        },
    }

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=_mock_asset()), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    # Only open ports: 80 and 443 — port 22 is closed and should be excluded
    assert count == 2


# ---------------------------------------------------------------------------
# crt.sh wildcard and multivalue name_value handling
# ---------------------------------------------------------------------------

async def test_wildcard_domain_stripped():
    """name_value '*.example.com' is stripped to 'example.com'."""
    from src.normalizer import normalize_output
    raw_lines = [json.dumps({"name_value": "*.example.com", "issuer_name": "Let's Encrypt"})]
    descriptor = _descriptor("jsonl", asset_field="name_value")

    captured = []

    async def capture(session, org_id, asset_type, asset_value):
        captured.append(asset_value)
        return _mock_asset()

    with patch("src.normalizer.upsert_asset", side_effect=capture), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 1
    assert "example.com" in captured
    assert "*.example.com" not in captured


async def test_multiline_name_value_uses_first_non_wildcard():
    """name_value with newline-separated names picks the first non-wildcard entry."""
    from src.normalizer import normalize_output
    # crt.sh sometimes returns "*.example.com\nexample.com" as name_value
    raw_lines = [json.dumps({"name_value": "*.example.com\nexample.com", "issuer_name": "DigiCert"})]
    descriptor = _descriptor("jsonl", asset_field="name_value")

    captured = []

    async def capture(session, org_id, asset_type, asset_value):
        captured.append(asset_value)
        return _mock_asset()

    with patch("src.normalizer.upsert_asset", side_effect=capture), \
         patch("src.normalizer.upsert_finding", new_callable=AsyncMock, return_value=MagicMock()):
        count = await normalize_output(raw_lines, descriptor, uuid.uuid4(), _mock_session())

    assert count == 1
    assert "example.com" in captured
    assert "*.example.com" not in captured
