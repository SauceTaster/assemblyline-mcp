"""Integration tests for the search tool family."""

from __future__ import annotations

from fastmcp import Client


async def test_search_returns_envelope_shape(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_search", {"index": "submission", "query": "*:*"})
    assert set(result.data) >= {"total", "items"}


async def test_search_fields(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_search_fields", {"index": "submission"})
    assert "classification" in result.data


async def test_search_facet(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_search_facet", {"index": "alert", "field": "status"})
    assert isinstance(result.data, dict)


async def test_search_stats(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_search_stats", {"index": "submission", "field": "max_score"})
    assert "count" in result.data
