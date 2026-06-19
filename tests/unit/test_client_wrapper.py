"""Unit tests for AsyncALClient (no network)."""

from __future__ import annotations

import pytest
from fastmcp.exceptions import ToolError

from assemblyline_mcp.client import AsyncALClient
from assemblyline_mcp.config import Settings
from assemblyline_mcp.errors import ClientError


class _FakeRaw:
    current_user = "admin"

    def ok(self) -> dict[str, bool]:
        return {"ok": True}


def _client() -> AsyncALClient:
    return AsyncALClient(_FakeRaw(), Settings(url="https://al.example.org", apikey_user="u", apikey="k"))


async def test_run_returns_value() -> None:
    client = _client()
    assert await client.run(lambda raw: raw.ok()) == {"ok": True}


async def test_run_maps_client_error_to_tool_error() -> None:
    client = _client()

    def boom(raw: object) -> None:
        raise ClientError("missing", 404)

    with pytest.raises(ToolError) as excinfo:
        await client.run(boom)
    assert "404" in str(excinfo.value)


async def test_current_user_passthrough() -> None:
    assert _client().current_user == "admin"


async def test_aclose_is_safe() -> None:
    # No real session on the fake client; aclose must not raise.
    await _client().aclose()
