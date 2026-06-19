"""Integration tests for submission/ingest tools against the mock AssemblyLine."""

from __future__ import annotations

import pytest
from fastmcp import Client

SHA = "a" * 64


async def test_submit_by_sha256(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_submit", {"sha256": SHA})
    assert result.data["state"] == "completed"
    assert result.data["sid"].startswith("sub-")


async def test_submit_requires_exactly_one_source(server: object) -> None:
    async with Client(server) as client:
        with pytest.raises(Exception) as excinfo:
            await client.call_tool("al_submit", {})
    assert "exactly one" in str(excinfo.value)


async def test_ingest_and_drain_queue(server: object) -> None:
    async with Client(server) as client:
        ingest = await client.call_tool("al_ingest", {"sha256": SHA, "nq": "q1"})
        assert "ingest_id" in ingest.data
        messages = await client.call_tool("al_ingest_get_messages", {"nq": "q1"})
    assert isinstance(messages.data, list)
    assert messages.data[0]["notification"]["queue"] == "q1"


async def test_submission_views(server: object) -> None:
    async with Client(server) as client:
        assert (await client.call_tool("al_submission", {"sid": "sub-x"})).data["sid"] == "sub-x"
        assert (await client.call_tool("al_submission_full", {"sid": "sub-x"})).data["state"] == "completed"
        assert (await client.call_tool("al_submission_is_completed", {"sid": "sub-x"})).data is True


async def test_unknown_submission_maps_to_error(server: object) -> None:
    async with Client(server) as client:
        with pytest.raises(Exception) as excinfo:
            await client.call_tool("al_submission", {"sid": "MISSING"})
    assert "404" in str(excinfo.value)
