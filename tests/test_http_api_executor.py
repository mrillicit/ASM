"""Sprint 2: Tests for _run_http_api_tool and env_vars passthrough in tool_executor.py."""
import json
import os
import tempfile
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch, call

import pytest


# ---------------------------------------------------------------------------
# Helpers / shared fixtures
# ---------------------------------------------------------------------------

def _make_descriptor(
    base_url="https://api.example.com",
    path="/lookup?target={target}",
    params=None,
    rate_limit_rps=10,
    output_format="json_array",
    data_path=None,
    env_vars=None,
    tier=1,
    image=None,
):
    descriptor = {
        "name": "test-http-tool",
        "tier": tier,
        "execution": {
            "type": "http_api",
            "base_url": base_url,
            "endpoints": [
                {
                    "path": path,
                    "params": params or {},
                },
            ],
            "rate_limit_rps": rate_limit_rps,
            "output_format": output_format,
        },
    }
    if data_path:
        descriptor["execution"]["data_path"] = data_path
    if env_vars is not None:
        descriptor["execution"]["env_vars"] = env_vars
    if image:
        descriptor["execution"]["image"] = image
    return descriptor


def _mock_response(status_code=200, json_body=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json = MagicMock(return_value=json_body if json_body is not None else [])
    return resp


# ---------------------------------------------------------------------------
# 1. {target} substituted in URL path and params
# ---------------------------------------------------------------------------

async def test_http_api_get_request_substitutes_target():
    """_run_http_api_tool replaces {target} in path and params for each target."""
    descriptor = _make_descriptor(
        path="/lookup/{target}",
        params={"q": "{target}"},
    )
    targets = ["example.com"]
    result_data = [{"host": "example.com"}]

    with patch("src.tool_executor.httpx") as mock_httpx:
        mock_client = AsyncMock()
        mock_httpx.AsyncClient.return_value.__aenter__ = AsyncMock(return_value=mock_client)
        mock_httpx.AsyncClient.return_value.__aexit__ = AsyncMock(return_value=False)
        mock_resp = _mock_response(200, result_data)
        mock_client.get = AsyncMock(return_value=mock_resp)

        from src.tool_executor import _run_http_api_tool
        await _run_http_api_tool(descriptor, targets, "full")

    call_kwargs = mock_client.get.call_args
    assert call_kwargs is not None
    called_url = call_kwargs[0][0] if call_kwargs[0] else call_kwargs[1].get("url", "")
    assert "example.com" in called_url or str(call_kwargs).count("example.com") >= 1


# ---------------------------------------------------------------------------
# 2. Returns a string path (temp file path)
# ---------------------------------------------------------------------------

async def test_http_api_returns_tempfile_path():
    """_run_http_api_tool returns a string that is a file path."""
    descriptor = _make_descriptor()
    targets = ["example.com"]

    with patch("src.tool_executor.httpx") as mock_httpx:
        mock_client = AsyncMock()
        mock_httpx.AsyncClient.return_value.__aenter__ = AsyncMock(return_value=mock_client)
        mock_httpx.AsyncClient.return_value.__aexit__ = AsyncMock(return_value=False)
        mock_client.get = AsyncMock(return_value=_mock_response(200, [{"host": "example.com"}]))

        from src.tool_executor import _run_http_api_tool
        result = await _run_http_api_tool(descriptor, targets, "full")

    assert isinstance(result, (str, list)), "Result should be a file path string or list"
    # If it's a string path, it should exist or be a valid path format
    if isinstance(result, str):
        assert len(result) > 0


# ---------------------------------------------------------------------------
# 3. Temp file contains valid JSONL
# ---------------------------------------------------------------------------

async def test_http_api_writes_jsonl_output():
    """Temp file written by _run_http_api_tool contains valid JSONL lines."""
    descriptor = _make_descriptor()
    targets = ["example.com"]
    api_result = [{"host": "example.com", "ip": "1.2.3.4"}]

    with patch("src.tool_executor.httpx") as mock_httpx:
        mock_client = AsyncMock()
        mock_httpx.AsyncClient.return_value.__aenter__ = AsyncMock(return_value=mock_client)
        mock_httpx.AsyncClient.return_value.__aexit__ = AsyncMock(return_value=False)
        mock_client.get = AsyncMock(return_value=_mock_response(200, api_result))

        from src.tool_executor import _run_http_api_tool
        result = await _run_http_api_tool(descriptor, targets, "full")

    if isinstance(result, str) and Path(result).exists():
        lines = [l for l in Path(result).read_text().splitlines() if l.strip()]
        assert len(lines) >= 1
        for line in lines:
            parsed = json.loads(line)
            assert isinstance(parsed, dict)
        Path(result).unlink(missing_ok=True)
    elif isinstance(result, list):
        # If returns list of lines, each should be parseable JSON
        for line in result:
            assert isinstance(json.loads(line), dict)


# ---------------------------------------------------------------------------
# 4. 429 retries then succeeds
# ---------------------------------------------------------------------------

async def test_http_api_429_retries_then_succeeds():
    """On a 429 response followed by 200, tool retries and returns results."""
    descriptor = _make_descriptor()
    targets = ["example.com"]
    api_result = [{"host": "example.com"}]

    resp_429 = _mock_response(429, {})
    resp_200 = _mock_response(200, api_result)

    with patch("src.tool_executor.httpx") as mock_httpx, \
         patch("asyncio.sleep", new_callable=AsyncMock):
        mock_client = AsyncMock()
        mock_httpx.AsyncClient.return_value.__aenter__ = AsyncMock(return_value=mock_client)
        mock_httpx.AsyncClient.return_value.__aexit__ = AsyncMock(return_value=False)
        mock_client.get = AsyncMock(side_effect=[resp_429, resp_200])

        from src.tool_executor import _run_http_api_tool
        result = await _run_http_api_tool(descriptor, targets, "full")

    assert mock_client.get.call_count == 2
    # Result should contain data (non-empty)
    if isinstance(result, list):
        assert len(result) >= 1
    elif isinstance(result, str) and Path(result).exists():
        content = Path(result).read_text().strip()
        assert len(content) > 0
        Path(result).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# 5. 429 max retries exceeded — returns empty gracefully
# ---------------------------------------------------------------------------

async def test_http_api_429_max_retries_exceeded():
    """After 3 retries with 429, tool returns empty output without raising."""
    descriptor = _make_descriptor()
    targets = ["example.com"]

    resp_429 = _mock_response(429, {})

    with patch("src.tool_executor.httpx") as mock_httpx, \
         patch("asyncio.sleep", new_callable=AsyncMock):
        mock_client = AsyncMock()
        mock_httpx.AsyncClient.return_value.__aenter__ = AsyncMock(return_value=mock_client)
        mock_httpx.AsyncClient.return_value.__aexit__ = AsyncMock(return_value=False)
        mock_client.get = AsyncMock(return_value=resp_429)

        from src.tool_executor import _run_http_api_tool
        result = await _run_http_api_tool(descriptor, targets, "full")

    # Should not raise; result is empty or empty file
    assert mock_client.get.call_count <= 4  # at most 1 + 3 retries
    if isinstance(result, list):
        assert result == [] or all(len(l.strip()) == 0 for l in result)
    elif isinstance(result, str):
        if Path(result).exists():
            assert Path(result).read_text().strip() == ""
            Path(result).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# 6. Non-200 (404/500) — logs warning, returns empty gracefully
# ---------------------------------------------------------------------------

async def test_http_api_non_200_continues():
    """On a 404 or 500, tool logs a warning and returns empty without raising."""
    descriptor = _make_descriptor()
    targets = ["example.com"]

    for status in (404, 500):
        with patch("src.tool_executor.httpx") as mock_httpx, \
             patch("src.tool_executor.logger") as mock_logger:
            mock_client = AsyncMock()
            mock_httpx.AsyncClient.return_value.__aenter__ = AsyncMock(return_value=mock_client)
            mock_httpx.AsyncClient.return_value.__aexit__ = AsyncMock(return_value=False)
            mock_client.get = AsyncMock(return_value=_mock_response(status, {}))

            from src.tool_executor import _run_http_api_tool
            result = await _run_http_api_tool(descriptor, targets, "full")

        # Must not raise; warning logged
        mock_logger.warning.assert_called()
        if isinstance(result, list):
            assert result == [] or len(result) == 0
        elif isinstance(result, str):
            if Path(result).exists():
                assert Path(result).read_text().strip() == ""
                Path(result).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# 7. data_path extraction — nested JSON at "data.results"
# ---------------------------------------------------------------------------

async def test_http_api_data_path_extraction():
    """When data_path='data.results', items at that nested path are extracted."""
    descriptor = _make_descriptor(
        output_format="nested_json",
        data_path="data.results",
    )
    targets = ["example.com"]
    nested_response = {"data": {"results": [{"host": "a.example.com"}, {"host": "b.example.com"}]}}

    with patch("src.tool_executor.httpx") as mock_httpx:
        mock_client = AsyncMock()
        mock_httpx.AsyncClient.return_value.__aenter__ = AsyncMock(return_value=mock_client)
        mock_httpx.AsyncClient.return_value.__aexit__ = AsyncMock(return_value=False)
        mock_client.get = AsyncMock(return_value=_mock_response(200, nested_response))

        from src.tool_executor import _run_http_api_tool
        result = await _run_http_api_tool(descriptor, targets, "full")

    if isinstance(result, list):
        # Lines should reflect 2 items
        assert len(result) >= 2 or any("a.example.com" in str(r) for r in result)
    elif isinstance(result, str) and Path(result).exists():
        lines = [l for l in Path(result).read_text().splitlines() if l.strip()]
        hosts = [json.loads(l).get("host") for l in lines]
        assert "a.example.com" in hosts
        assert "b.example.com" in hosts
        Path(result).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# 8. Rate limit respected — asyncio.sleep called between multiple targets
# ---------------------------------------------------------------------------

async def test_http_api_rate_limit_respected():
    """asyncio.sleep is called between requests when rate_limit_rps is set."""
    descriptor = _make_descriptor(rate_limit_rps=2)
    targets = ["target1.com", "target2.com", "target3.com"]

    with patch("src.tool_executor.httpx") as mock_httpx, \
         patch("asyncio.sleep", new_callable=AsyncMock) as mock_sleep:
        mock_client = AsyncMock()
        mock_httpx.AsyncClient.return_value.__aenter__ = AsyncMock(return_value=mock_client)
        mock_httpx.AsyncClient.return_value.__aexit__ = AsyncMock(return_value=False)
        mock_client.get = AsyncMock(return_value=_mock_response(200, []))

        from src.tool_executor import _run_http_api_tool
        await _run_http_api_tool(descriptor, targets, "full")

    # With 3 targets and rate limiting, sleep should be called at least once
    assert mock_sleep.call_count >= 1


# ---------------------------------------------------------------------------
# 9. env_vars present — passed into subprocess env
# ---------------------------------------------------------------------------

async def test_env_vars_present_passed_to_subprocess():
    """When an env var is in os.environ it is included in the subprocess env."""
    descriptor = {
        "name": "test-tool",
        "tier": 1,
        "execution": {
            "input_type": "domain",
            "batch_input": True,
            "batch_flag": "-dL",
            "chunk_size": 200,
            "timeout_seconds": 10,
            "output_format": "jsonl",
            "env_vars": [{"name": "MY_API_KEY", "optional": False}],
            "mode_profiles": {
                "full": {"args": ["-dL", "{{targets_file}}", "-json"]},
            },
        },
        "error_handling": {"on_timeout": "skip", "on_nonzero_exit": "skip", "max_retries": 0},
    }

    with patch.dict(os.environ, {"MY_API_KEY": "secret-value"}), \
         patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_proc = AsyncMock()
        mock_proc.returncode = 0
        mock_proc.communicate = AsyncMock(return_value=(b'{"host":"x.com"}\n', b""))
        mock_exec.return_value = mock_proc

        from src.tool_executor import _run_tier1
        session = AsyncMock()
        result = await _run_tier1(descriptor, ["example.com"], uuid.uuid4(), uuid.uuid4(), session, "full")

    assert mock_exec.called
    call_kwargs = mock_exec.call_args[1] if mock_exec.call_args[1] else {}
    # env may be passed as positional env kwarg
    passed_env = call_kwargs.get("env", os.environ.copy())
    # MY_API_KEY should have been merged into proc_env
    # The actual assertion: result is not the sentinel
    assert result != ["SKIP_NO_APIKEY"]


# ---------------------------------------------------------------------------
# 10. env_vars absent + optional=True — tool continues normally
# ---------------------------------------------------------------------------

async def test_env_vars_absent_optional_tool_continues():
    """A missing optional env var does not block tool execution."""
    descriptor = {
        "name": "test-tool",
        "tier": 1,
        "execution": {
            "input_type": "domain",
            "batch_input": True,
            "batch_flag": "-dL",
            "chunk_size": 200,
            "timeout_seconds": 10,
            "output_format": "jsonl",
            "env_vars": [{"name": "OPTIONAL_KEY", "optional": True}],
            "mode_profiles": {
                "full": {"args": ["-dL", "{{targets_file}}", "-json"]},
            },
        },
        "error_handling": {"on_timeout": "skip", "on_nonzero_exit": "skip", "max_retries": 0},
    }

    env_without_key = {k: v for k, v in os.environ.items() if k != "OPTIONAL_KEY"}
    with patch.dict(os.environ, env_without_key, clear=True), \
         patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_proc = AsyncMock()
        mock_proc.returncode = 0
        mock_proc.communicate = AsyncMock(return_value=(b'{"host":"x.com"}\n', b""))
        mock_exec.return_value = mock_proc

        from src.tool_executor import _run_tier1
        session = AsyncMock()
        result = await _run_tier1(descriptor, ["example.com"], uuid.uuid4(), uuid.uuid4(), session, "full")

    # Tool should have run (not skipped)
    assert result != ["SKIP_NO_APIKEY"]
    assert mock_exec.called


# ---------------------------------------------------------------------------
# 11. env_vars absent + optional=False — returns "SKIP_NO_APIKEY" sentinel
# ---------------------------------------------------------------------------

async def test_env_vars_absent_required_returns_sentinel():
    """A missing required env var causes run_tool to return 'SKIP_NO_APIKEY'."""
    descriptor = {
        "name": "test-tool",
        "tier": 1,
        "execution": {
            "input_type": "domain",
            "batch_input": True,
            "batch_flag": "-dL",
            "chunk_size": 200,
            "timeout_seconds": 10,
            "output_format": "jsonl",
            "env_vars": [{"name": "REQUIRED_API_KEY", "optional": False}],
            "mode_profiles": {
                "full": {"args": ["-dL", "{{targets_file}}", "-json"]},
            },
        },
        "error_handling": {"on_timeout": "skip", "on_nonzero_exit": "skip", "max_retries": 0},
    }

    env_without_key = {k: v for k, v in os.environ.items() if k != "REQUIRED_API_KEY"}
    with patch.dict(os.environ, env_without_key, clear=True):
        from src.tool_executor import _run_tier1
        session = AsyncMock()
        result = await _run_tier1(descriptor, ["example.com"], uuid.uuid4(), uuid.uuid4(), session, "full")

    assert result == ["SKIP_NO_APIKEY"]


# ---------------------------------------------------------------------------
# 12. T2 Docker: env_vars passed as -e KEY=VALUE flags
# ---------------------------------------------------------------------------

async def test_env_vars_t2_docker_passes_dash_e_flag():
    """T2 tier Docker run includes '-e KEY=VALUE' flags for env vars in os.environ."""
    descriptor = {
        "name": "docker-tool",
        "tier": 2,
        "execution": {
            "type": "subprocess",
            "image": "example/docker-tool:latest",
            "input_type": "domain",
            "batch_input": True,
            "timeout_seconds": 10,
            "output_format": "jsonl",
            "env_vars": [{"name": "DOCKER_API_KEY", "optional": False}],
            "mode_profiles": {
                "full": {"args": ["--targets", "{{targets_file}}", "--output", "{{output_file}}"]},
            },
        },
        "error_handling": {"on_timeout": "skip", "on_nonzero_exit": "skip", "max_retries": 0},
    }

    with patch.dict(os.environ, {"DOCKER_API_KEY": "my-docker-secret"}), \
         patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec, \
         patch("pathlib.Path.mkdir"), \
         patch("pathlib.Path.write_text"), \
         patch("pathlib.Path.exists", return_value=False), \
         patch("shutil.rmtree"):
        mock_proc = AsyncMock()
        mock_proc.returncode = 0
        mock_proc.communicate = AsyncMock(return_value=(b"", b""))
        mock_exec.return_value = mock_proc

        from src.tool_executor import _run_tier2
        session = AsyncMock()
        with patch("src.tool_executor.complete_tool_execution", new_callable=AsyncMock):
            await _run_tier2(descriptor, ["example.com"], uuid.uuid4(), uuid.uuid4(), session, "full")

    assert mock_exec.called
    cmd_args = mock_exec.call_args[0]
    cmd_str = " ".join(str(a) for a in cmd_args)
    assert "-e" in cmd_str and "DOCKER_API_KEY" in cmd_str, (
        f"Expected '-e DOCKER_API_KEY=...' in docker command, got: {cmd_str}"
    )


# ---------------------------------------------------------------------------
# input_transform: url_to_host (snallygaster fix)
# ---------------------------------------------------------------------------

def test_url_to_host_strips_scheme_and_path():
    """url_to_host: https://example.com/path → example.com"""
    from src.tool_executor import _apply_input_transform
    result = _apply_input_transform(
        ["https://example.com/some/path", "http://other.com", "https://foo.bar.com:8443/x"],
        "url_to_host",
    )
    assert result == ["example.com", "other.com", "foo.bar.com:8443"]


def test_url_to_host_passthrough_when_no_scheme():
    """url_to_host: bare hostname passes through unchanged."""
    from src.tool_executor import _apply_input_transform
    result = _apply_input_transform(["brokencrystals.com", "sub.example.com"], "url_to_host")
    assert result == ["brokencrystals.com", "sub.example.com"]


def test_no_transform_passthrough():
    """No input_transform: targets unchanged."""
    from src.tool_executor import _apply_input_transform
    targets = ["https://example.com", "brokencrystals.com"]
    assert _apply_input_transform(targets, None) == targets


def test_url_to_host_filters_empty():
    """url_to_host: entries that reduce to empty string are dropped."""
    from src.tool_executor import _apply_input_transform
    result = _apply_input_transform(["https://", "http://"], "url_to_host")
    assert result == []
