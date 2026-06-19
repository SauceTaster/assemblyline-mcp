"""Integration tests for the agentic analysis tools against the mock AssemblyLine."""

from __future__ import annotations

import base64

import pytest
from fastmcp import Client

SHA = "a" * 64


async def test_analyze_returns_verdict_digest(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_analyze", {"sha256": SHA, "wait_seconds": 5})
    d = result.data
    assert d["completed"] is True
    assert d["verdict"] == "malicious"
    assert d["max_score"] == 1000
    assert "AntiVirus" in [s["name"] for s in d["flagged_services"]]
    assert d["iocs"]["domains"] == ["evil.example.com"]
    assert d["antivirus"] == ["ClamAV.Eicar-Test-Signature"]


async def test_analyze_requires_one_source(server: object) -> None:
    async with Client(server) as client:
        with pytest.raises(Exception) as excinfo:
            await client.call_tool("al_analyze", {})
    assert "exactly one" in str(excinfo.value)


async def test_analyze_by_url(server: object) -> None:
    async with Client(server) as client:
        d = (await client.call_tool("al_analyze", {"url": "http://evil.example.com", "wait_seconds": 5})).data
    assert d["completed"] is True
    assert d["verdict"] == "malicious"


async def test_analyze_by_content(server: object) -> None:
    b64 = base64.b64encode(b"MZ\x90\x00 mock content").decode()
    async with Client(server) as client:
        d = (await client.call_tool("al_analyze", {"content_base64": b64, "wait_seconds": 5})).data
    assert d["completed"] is True


async def test_analyze_invalid_base64(server: object) -> None:
    async with Client(server) as client:
        with pytest.raises(Exception) as excinfo:
            await client.call_tool("al_analyze", {"content_base64": "not!base64"})
    assert "valid base64" in str(excinfo.value)


async def test_analyze_returns_poll_handle_when_still_processing(server: object) -> None:
    # A sid containing PENDING makes the mock report not-completed; wait_seconds=0 returns the handle.
    async with Client(server) as client:
        d = (await client.call_tool("al_analyze", {"sha256": "PENDING" + "0" * 57, "wait_seconds": 0})).data
    assert d["completed"] is False
    assert d["state"] == "processing"
    assert "al_submission_digest" in d["message"]


async def test_submission_digest(server: object) -> None:
    async with Client(server) as client:
        d = (await client.call_tool("al_submission_digest", {"sid": "sub-1"})).data
    assert d["verdict"] == "malicious"
    assert d["iocs"]["domains"] == ["evil.example.com"]
    assert d["iocs"]["ips"] == ["203.0.113.10"]
    assert d["antivirus"] == ["ClamAV.Eicar-Test-Signature"]
    assert "av_detections" not in d["iocs"]


async def test_verdict_thresholds_reads_flat_config(mock_al_url: str) -> None:
    # The deployment override path: mock help/configuration sets malicious=800 (flat dotted keys).
    from assemblyline_mcp.client import AsyncALClient
    from assemblyline_mcp.config import Settings

    client = await AsyncALClient.create(Settings(url=mock_al_url, apikey_user="admin", apikey="x:y"))
    try:
        thresholds = await client.verdict_thresholds()
    finally:
        await client.aclose()
    assert thresholds["malicious"] == 800
    assert thresholds["suspicious"] == 200


async def test_submission_iocs(server: object) -> None:
    async with Client(server) as client:
        iocs = (await client.call_tool("al_submission_iocs", {"sid": "sub-1"})).data
    assert iocs["domains"] == ["evil.example.com"]
    assert iocs["ips"] == ["203.0.113.10"]
    assert iocs["av_detections"] == ["ClamAV.Eicar-Test-Signature"]


async def test_find_related(server: object) -> None:
    async with Client(server) as client:
        rel = (await client.call_tool("al_find_related", {"indicator": "evil.example.com"})).data
    assert set(rel) == {"submission", "file", "alert"}
    assert "items" in rel["submission"]


async def test_find_related_custom_indices(server: object) -> None:
    async with Client(server) as client:
        rel = (await client.call_tool("al_find_related", {"indicator": SHA, "indices": ["file"], "rows": 5})).data
    assert set(rel) == {"file"}
