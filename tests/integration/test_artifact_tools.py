"""Integration tests for tools that were previously exercised only via the
permissive catch-all — now backed by faithfully-pathed mock endpoints so a real
client method name / URL / response-shape regression is caught."""

from __future__ import annotations

import json

import pytest
from fastmcp import Client

SHA = "a" * 64


def _text(result: object) -> str:
    # list/str tool returns land in `content` (not structured_content), so read the text block.
    return result.content[0].text  # type: ignore[attr-defined]


async def test_file_children(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_file_children", {"sha256": SHA})
    children = json.loads(_text(result))
    assert children[0]["sha256"] == "b" * 64


async def test_file_strings(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_file_strings", {"sha256": SHA})
    assert json.loads(_text(result)) == ["MOCK-STRING-1", "MOCK-STRING-2"]


async def test_file_ascii_and_hex_are_strings(server: object) -> None:
    async with Client(server) as client:
        ascii_res = await client.call_tool("al_file_ascii", {"sha256": SHA})
        hex_res = await client.call_tool("al_file_hex", {"sha256": SHA})
    assert "ASCII" in _text(ascii_res)
    assert _text(hex_res) != ""


async def test_result_and_error(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_result", {"key": f"{SHA}.AntiVirus.v4_0.x"})
        error = await client.call_tool("al_error", {"error_key": f"{SHA}.AntiVirus.v4_0.e.x"})
    assert "result" in result.data
    assert error.data["type"] == "EXCEPTION"


async def test_hash_search_and_heuristics(server: object) -> None:
    async with Client(server) as client:
        hs = await client.call_tool("al_hash_search", {"h": SHA})
        heur = await client.call_tool("al_heuristics", {"heuristic_id": "AV.HEUR.1"})
    assert "al" in hs.data
    assert heur.data["heur_id"] == "AV.HEUR.1"


async def test_submission_file(server: object) -> None:
    async with Client(server) as client:
        result = await client.call_tool("al_submission_file", {"sid": "sub-1", "sha256": SHA})
    assert "results" in result.data and "errors" in result.data


async def test_forbidden_maps_to_error(server: object) -> None:
    async with Client(server) as client:
        with pytest.raises(Exception) as excinfo:
            await client.call_tool("al_file_info", {"sha256": "FORBIDDEN"})
    assert "403" in str(excinfo.value)
