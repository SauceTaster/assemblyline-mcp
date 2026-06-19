"""End-to-end test: the server as a real subprocess over stdio."""

from __future__ import annotations

import os
import sys

from fastmcp import Client
from fastmcp.client.transports import StdioTransport


def _env(mock_al_url: str) -> dict[str, str]:
    # StdioTransport does not inherit the parent env, so pass everything explicitly.
    return {
        **os.environ,
        "AL_URL": mock_al_url,
        "AL_APIKEY_USER": "admin",
        "AL_APIKEY": "test:fake-key",
    }


async def test_e2e_stdio_roundtrip(mock_al_url: str) -> None:
    transport = StdioTransport(
        command=sys.executable,
        args=["-m", "assemblyline_mcp", "serve", "--transport", "stdio"],
        env=_env(mock_al_url),
        keep_alive=False,  # terminate the subprocess deterministically on context exit
    )
    async with Client(transport) as client:
        tools = await client.list_tools()
        assert any(tool.name == "al_whoami" for tool in tools)

        whoami = await client.call_tool("al_whoami", {})
        assert whoami.data["username"] == "admin"

        submitted = await client.call_tool("al_submit", {"sha256": "b" * 64})
        assert submitted.data["state"] == "completed"
