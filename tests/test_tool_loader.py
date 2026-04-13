"""Tests for M2 YAML plugin loader — src/tool_loader.py"""
import tempfile
from pathlib import Path
import pytest
import yaml


def _write_yaml(directory: Path, filename: str, data: dict) -> None:
    with (directory / filename).open("w") as f:
        yaml.dump(data, f)


def _valid_descriptor(name="testtool") -> dict:
    return {
        "name": name, "version": "1.0", "enabled": True, "tier": 1,
        "stage": "discovery",
        "execution": {
            "input_type": "domain", "batch_input": True, "batch_flag": "-dL",
            "chunk_size": 100, "timeout_seconds": 600, "output_format": "jsonl",
            "mode_profiles": {"full": {"args": ["-dL", "{{targets_file}}"]}}
        },
        "output_parser": {
            "asset_field": "host", "asset_type": "domain",
            "finding_type": "subdomain", "title_template": "Found: {{host}}"
        },
    }


def test_load_tools_returns_list_from_yaml():
    from src.tool_loader import load_tools
    with tempfile.TemporaryDirectory() as tmpdir:
        _write_yaml(Path(tmpdir), "mytool.yaml", _valid_descriptor("mytool"))
        tools = load_tools(Path(tmpdir))
    assert len(tools) == 1
    assert tools[0]["name"] == "mytool"


def test_load_tools_skips_disabled():
    from src.tool_loader import load_tools
    with tempfile.TemporaryDirectory() as tmpdir:
        desc = _valid_descriptor("disabled_tool")
        desc["enabled"] = False
        _write_yaml(Path(tmpdir), "disabled.yaml", desc)
        tools = load_tools(Path(tmpdir))
    assert tools == []


def test_load_tools_skips_missing_required_fields():
    from src.tool_loader import load_tools
    with tempfile.TemporaryDirectory() as tmpdir:
        _write_yaml(Path(tmpdir), "bad.yaml", {"name": "bad"})  # missing stage, tier, etc.
        tools = load_tools(Path(tmpdir))
    assert tools == []


def test_load_tools_empty_dir_returns_empty():
    from src.tool_loader import load_tools
    with tempfile.TemporaryDirectory() as tmpdir:
        tools = load_tools(Path(tmpdir))
    assert tools == []


def test_load_tools_missing_dir_returns_empty():
    from src.tool_loader import load_tools
    tools = load_tools(Path("/nonexistent/path/tools"))
    assert tools == []


def test_load_tools_multiple_tools_sorted():
    from src.tool_loader import load_tools
    with tempfile.TemporaryDirectory() as tmpdir:
        _write_yaml(Path(tmpdir), "ztool.yaml", _valid_descriptor("ztool"))
        _write_yaml(Path(tmpdir), "atool.yaml", _valid_descriptor("atool"))
        tools = load_tools(Path(tmpdir))
    assert len(tools) == 2
    assert tools[0]["name"] == "atool"  # sorted alphabetically
    assert tools[1]["name"] == "ztool"


def test_loads_real_subfinder_yaml():
    from src.tool_loader import load_tools
    tools_dir = Path(__file__).parent.parent / "tools"
    tools = load_tools(tools_dir)
    names = [t["name"] for t in tools]
    assert "subfinder" in names


def test_loads_real_nmap_yaml():
    from src.tool_loader import load_tools
    tools_dir = Path(__file__).parent.parent / "tools"
    tools = load_tools(tools_dir)
    names = [t["name"] for t in tools]
    assert "nmap" in names


def test_subfinder_descriptor_has_correct_shape():
    from src.tool_loader import load_tools
    tools_dir = Path(__file__).parent.parent / "tools"
    tools = load_tools(tools_dir)
    subfinder = next(t for t in tools if t["name"] == "subfinder")
    assert subfinder["tier"] == 1
    assert subfinder["stage"] == "discovery"
    assert "full" in subfinder["execution"]["mode_profiles"]
    assert subfinder["output_parser"]["asset_field"] == "host"
    assert subfinder["ocsf"]["class_uid"] == 4003


def test_nmap_descriptor_has_correct_shape():
    from src.tool_loader import load_tools
    tools_dir = Path(__file__).parent.parent / "tools"
    tools = load_tools(tools_dir)
    nmap = next(t for t in tools if t["name"] == "nmap")
    assert nmap["tier"] == 1
    assert nmap["stage"] == "enumeration"
    assert nmap["ocsf"]["class_uid"] == 4001
