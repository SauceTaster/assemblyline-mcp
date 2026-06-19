"""Opt-in smoke test against a real AssemblyLine instance.

Skipped unless ``AL_URL_REAL`` is set (see ``conftest.pytest_collection_modifyitems``).
Credentials come from the standard ``AL_APIKEY_USER`` + ``AL_APIKEY`` (or
``AL_USERNAME`` + ``AL_PASSWORD``) environment variables.
"""

from __future__ import annotations

import os

import pytest
from fastmcp import Client

pytestmark = pytest.mark.real_al


def _real_settings() -> object:
    from assemblyline_mcp.config import Settings

    settings = Settings(url=os.environ["AL_URL_REAL"])
    if not settings.has_auth():
        pytest.skip("real-AL credentials not provided (AL_APIKEY_USER + AL_APIKEY)")
    return settings


async def test_real_whoami() -> None:
    from assemblyline_mcp.server import create_server

    server = create_server(_real_settings())  # type: ignore[arg-type]
    async with Client(server) as client:
        result = await client.call_tool("al_whoami", {})
    assert "username" in result.data


async def test_real_search_submission() -> None:
    from assemblyline_mcp.server import create_server

    server = create_server(_real_settings())  # type: ignore[arg-type]
    async with Client(server) as client:
        result = await client.call_tool("al_search", {"index": "submission", "query": "*:*", "rows": 1})
    assert "items" in result.data
