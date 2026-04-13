"""Shared pytest fixtures for ASM M1 tests."""
import uuid
from unittest.mock import AsyncMock, MagicMock
import pytest


@pytest.fixture
def async_session():
    session = AsyncMock()
    session.execute = AsyncMock()
    session.commit = AsyncMock()
    session.refresh = AsyncMock()
    session.add = MagicMock()
    return session


@pytest.fixture
def sample_descriptor():
    return {
        "name": "subfinder", "version": "2.6.3", "enabled": True, "tier": 1,
        "stage": "discovery",
        "execution": {
            "input_type": "domain", "batch_input": True, "batch_flag": "-dL",
            "chunk_size": 200, "timeout_seconds": 3600, "output_format": "jsonl",
            "mode_profiles": {
                "full": {"args": ["-dL", "{{targets_file}}", "-all", "-json", "-silent"]},
                "quick": {"args": ["-dL", "{{targets_file}}", "-json", "-silent"]},
            },
        },
        "output_parser": {
            "type": "jsonl", "asset_field": "host", "asset_type": "domain",
            "finding_type": "subdomain", "severity": "info",
            "title_template": "Subdomain discovered: {{host}}",
            "detail_fields": ["ip_addresses", "sources"],
        },
        "error_handling": {"on_timeout": "skip", "on_nonzero_exit": "skip", "max_retries": 0},
        "ocsf": {
            "class_uid": 4003, "class_name": "DNS Activity", "category_uid": 4,
            "activity_id": 1, "severity_id": 1, "status_id": 1,
            "field_mappings": {
                "src_endpoint.hostname": "host",
                "metadata.product.name": "subfinder",
                "finding.title": "{{title}}",
            },
        },
    }


@pytest.fixture
def sample_targets():
    return ["example.com", "test.com"]
