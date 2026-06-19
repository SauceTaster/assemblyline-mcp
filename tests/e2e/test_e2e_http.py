"""End-to-end test: the server as a real subprocess over streamable HTTP."""

from __future__ import annotations

import os
import subprocess
import sys
import time

import httpx
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from assemblyline_mcp.mock_al import free_port


def _env(mock_al_url: str) -> dict[str, str]:
    return {**os.environ, "AL_URL": mock_al_url, "AL_APIKEY_USER": "admin", "AL_APIKEY": "test:fake-key"}


def _wait_until_listening(url: str, proc: subprocess.Popen[bytes], attempts: int = 150) -> bool:
    for _ in range(attempts):
        if proc.poll() is not None:
            return False  # exited early (e.g. lost a port race) — caller may retry
        try:
            httpx.get(url, timeout=1.0)
            return True
        except httpx.ConnectError:
            time.sleep(0.1)
    return False


def _spawn_serving(
    extra_args: list[str], env: dict[str, str], attempts: int = 5
) -> tuple[subprocess.Popen[bytes], str]:
    """Spawn the http server, retrying on a lost free_port() -> bind race."""
    last_error = "unknown"
    for _ in range(attempts):
        port = free_port()
        url = f"http://127.0.0.1:{port}/mcp/"
        argv = [
            sys.executable,
            "-m",
            "assemblyline_mcp",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            *extra_args,
        ]
        proc = subprocess.Popen(argv, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if _wait_until_listening(url, proc):
            return proc, url
        last_error = f"exited with code {proc.returncode}"
        _terminate(proc)
    raise RuntimeError(f"server did not start listening after {attempts} attempts ({last_error})")


def _terminate(proc: subprocess.Popen[bytes]) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:  # pragma: no cover
        proc.kill()


async def test_e2e_http_roundtrip(mock_al_url: str) -> None:
    proc, url = _spawn_serving(["--transport", "http", "--path", "/mcp/"], _env(mock_al_url))
    try:
        async with Client(StreamableHttpTransport(url)) as client:
            tools = await client.list_tools()
            assert any(tool.name == "al_whoami" for tool in tools)

            whoami = await client.call_tool("al_whoami", {})
            assert whoami.data["username"] == "admin"
    finally:
        _terminate(proc)


async def test_streamable_http_alias_maps_to_http(mock_al_url: str) -> None:
    # `--transport streamable-http` must behave identically to `--transport http`.
    proc, url = _spawn_serving(["-t", "streamable-http"], _env(mock_al_url))
    try:
        async with Client(StreamableHttpTransport(url)) as client:
            assert (await client.call_tool("al_whoami", {})).data["username"] == "admin"
    finally:
        _terminate(proc)
