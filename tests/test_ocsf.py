"""M4: OCSF event builder tests."""
import pytest
from src.normalizer import build_ocsf_event


SUBFINDER_DESCRIPTOR = {
    "name": "subfinder",
    "ocsf": {
        "class_uid": 4003,
        "class_name": "DNS Activity",
        "category_uid": 4,
        "activity_id": 1,
        "severity_id": 1,
        "status_id": 1,
        "field_mappings": {
            "src_endpoint.hostname": "host",
            "metadata.product.name": "subfinder",
            "finding.title": "{{title}}",
        },
    },
}

NMAP_DESCRIPTOR = {
    "name": "nmap",
    "ocsf": {
        "class_uid": 4001,
        "class_name": "Network Activity",
        "category_uid": 4,
        "activity_id": 1,
        "severity_id": 1,
        "status_id": 1,
        "field_mappings": {
            "dst_endpoint.ip": "address",
            "dst_endpoint.port": "portid",
            "metadata.product.name": "nmap",
            "finding.title": "{{title}}",
        },
    },
}

NO_OCSF_DESCRIPTOR = {"name": "notool"}


# ---------------------------------------------------------------------------
# Basic structure
# ---------------------------------------------------------------------------

def test_build_ocsf_returns_none_when_no_ocsf_section():
    result = build_ocsf_event(NO_OCSF_DESCRIPTOR, {}, "some title")
    assert result is None


def test_build_ocsf_has_required_fields():
    event = build_ocsf_event(SUBFINDER_DESCRIPTOR, {"host": "example.com"}, "Subdomain: example.com")
    assert event is not None
    assert event["class_uid"] == 4003
    assert event["class_name"] == "DNS Activity"
    assert event["category_uid"] == 4
    assert event["activity_id"] == 1
    assert event["severity_id"] == 1
    assert event["status_id"] == 1


def test_build_ocsf_has_metadata():
    event = build_ocsf_event(SUBFINDER_DESCRIPTOR, {"host": "example.com"}, "Subdomain: example.com")
    assert "metadata" in event
    assert event["metadata"]["version"] == "1.1.0"
    assert event["metadata"]["product"]["name"] == "subfinder"


def test_build_ocsf_has_finding_title():
    title = "Subdomain discovered: test.example.com"
    event = build_ocsf_event(SUBFINDER_DESCRIPTOR, {"host": "test.example.com"}, title)
    assert event["finding"]["title"] == title


def test_build_ocsf_has_time():
    event = build_ocsf_event(SUBFINDER_DESCRIPTOR, {"host": "example.com"}, "test")
    assert "time" in event
    assert "T" in event["time"]  # ISO format


# ---------------------------------------------------------------------------
# Field mappings
# ---------------------------------------------------------------------------

def test_subfinder_maps_hostname():
    event = build_ocsf_event(SUBFINDER_DESCRIPTOR, {"host": "sub.example.com"}, "title")
    assert event["src_endpoint"]["hostname"] == "sub.example.com"


def test_nmap_maps_dst_endpoint():
    record = {"address": "192.168.1.1", "portid": "443"}
    event = build_ocsf_event(NMAP_DESCRIPTOR, record, "Open port 443")
    assert event["dst_endpoint"]["ip"] == "192.168.1.1"
    assert event["dst_endpoint"]["port"] == "443"


def test_title_template_resolved_from_title_arg():
    title = "Subdomain discovered: api.example.com"
    event = build_ocsf_event(SUBFINDER_DESCRIPTOR, {"host": "api.example.com"}, title)
    assert event["finding"]["title"] == title


def test_missing_record_field_falls_back_to_literal():
    """When record field is missing, the mapping source string is used as a literal constant."""
    record = {}  # no "host" field
    event = build_ocsf_event(SUBFINDER_DESCRIPTOR, record, "title")
    # "host" is the fallback literal when record["host"] is absent
    assert event.get("src_endpoint", {}).get("hostname") == "host"


def test_literal_string_in_mapping():
    """Literal non-template string in field_mappings used as-is."""
    descriptor = {
        "name": "testtool",
        "ocsf": {
            "class_uid": 1,
            "class_name": "Test",
            "category_uid": 1,
            "activity_id": 1,
            "field_mappings": {
                "metadata.product.name": "testtool",
            },
        },
    }
    event = build_ocsf_event(descriptor, {}, "title")
    assert event["metadata"]["product"]["name"] == "testtool"


# ---------------------------------------------------------------------------
# Integration: normalizer uses OCSF builder
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_normalize_output_populates_ocsf(tmp_path):
    """normalize_output passes ocsf event to upsert_finding."""
    import json
    import uuid
    from unittest.mock import AsyncMock, patch, MagicMock

    from src.normalizer import normalize_output

    descriptor = {
        "name": "subfinder",
        "output_parser": {
            "type": "jsonl",
            "asset_field": "host",
            "asset_type": "domain",
            "finding_type": "subdomain",
            "severity": "info",
            "title_template": "Subdomain discovered: {{host}}",
            "detail_fields": [],
        },
        "ocsf": {
            "class_uid": 4003,
            "class_name": "DNS Activity",
            "category_uid": 4,
            "activity_id": 1,
            "severity_id": 1,
            "status_id": 1,
            "field_mappings": {
                "src_endpoint.hostname": "host",
                "finding.title": "{{title}}",
            },
        },
    }

    lines = [json.dumps({"host": "sub.example.com"})]
    session = AsyncMock()
    scan_run_id = uuid.uuid4()

    fake_asset = MagicMock()
    fake_asset.id = uuid.uuid4()

    captured_ocsf = {}

    async def fake_upsert_finding(**kwargs):
        captured_ocsf.update({"ocsf": kwargs.get("ocsf")})
        return MagicMock()

    with patch("src.normalizer.upsert_asset", new_callable=AsyncMock, return_value=fake_asset), \
         patch("src.normalizer.upsert_finding", side_effect=fake_upsert_finding):
        await normalize_output(lines, descriptor, scan_run_id, session)

    assert captured_ocsf["ocsf"] is not None
    assert captured_ocsf["ocsf"]["class_uid"] == 4003
    assert captured_ocsf["ocsf"]["src_endpoint"]["hostname"] == "sub.example.com"
