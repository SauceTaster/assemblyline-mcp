"""Integration tests for file/result tools."""

from __future__ import annotations

import base64

import pytest
from fastmcp import Client

SHA = "a" * 64


async def test_file_info(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_file_info", {"sha256": SHA})
    assert result.data["sha256"] == SHA
    assert result.data["type"] == "executable/windows/pe32"


async def test_file_download_returns_base64(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_file_download", {"sha256": SHA})
    data = result.data
    assert data["truncated"] is False
    assert base64.b64decode(data["content_base64"]) == b"MOCK-FILE-CONTENT"


async def test_file_download_refuses_oversized(make_server) -> None:  # type: ignore[no-untyped-def]
    # Mock file.info reports size=1024; cap below that must refuse before fetching.
    server = make_server(max_download_bytes=10)
    async with Client(server) as client:
        result = await client.call_tool("al_file_download", {"sha256": SHA})
    assert result.data["truncated"] is True
    assert result.data["returned"] == 0
    assert result.data["content_base64"] == ""


async def test_file_ai_summary_is_string(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_file_ai_summary", {"sha256": SHA})
    assert isinstance(result.data, str)
    assert "summary" in result.data.lower()


async def test_unknown_file_maps_to_error(server: object) -> None:
    async with Client(server) as client:
        with pytest.raises(Exception) as excinfo:
            await client.call_tool("al_file_info", {"sha256": "MISSING"})
    assert "404" in str(excinfo.value)
