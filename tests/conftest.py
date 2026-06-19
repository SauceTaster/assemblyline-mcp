"""Shared pytest fixtures.

The mock AssemblyLine server runs once per session on an ephemeral port (a real
listening socket — required because the AssemblyLine client uses ``requests``).
Each test builds a fresh MCP server from the current environment and opens an
in-memory ``Client`` itself (event-loop hygiene).
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator

import pytest

from assemblyline_mcp.mock_al import run_mock_al

# Env vars the server consumes; cleared before each non-real test for isolation.
_SERVER_ENV_VARS = (
    "AL_URL",
    "AL_APIKEY_USER",
    "AL_APIKEY",
    "AL_USERNAME",
    "AL_PASSWORD",
    "AL_ALLOW_ADMIN",
    "AL_VERIFY_SSL",
    "AL_TIMEOUT",
    "AL_RETRIES",
    "AL_TRANSPORT",
    "AL_HOST",
    "AL_PORT",
    "AL_PATH",
    "AL_ALLOW_INSECURE_BIND",
    "AL_MAX_DOWNLOAD_BYTES",
    "AL_MASK_ERROR_DETAILS",
)


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip the ``real_al`` suite unless ``AL_URL_REAL`` is set."""
    if os.environ.get("AL_URL_REAL"):
        return
    skip_real = pytest.mark.skip(reason="set AL_URL_REAL to run the real-AssemblyLine suite")
    for item in items:
        if "real_al" in item.keywords:
            item.add_marker(skip_real)


@pytest.fixture(autouse=True)
def _clean_al_env(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate non-real tests from any ambient AL_* configuration."""
    if "real_al" in request.keywords:
        return
    for name in _SERVER_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(scope="session")
def mock_al_url() -> Iterator[str]:
    """A running mock AssemblyLine server; yields its base URL."""
    with run_mock_al() as url:
        yield url


@pytest.fixture
def al_env(mock_al_url: str, monkeypatch: pytest.MonkeyPatch) -> str:
    """Point the server's connection settings at the mock AssemblyLine."""
    monkeypatch.setenv("AL_URL", mock_al_url)
    monkeypatch.setenv("AL_APIKEY_USER", "admin")
    monkeypatch.setenv("AL_APIKEY", "test:fake-key")
    return mock_al_url


@pytest.fixture
def make_server(al_env: str) -> Callable[..., object]:
    """Factory building a fresh MCP server from the current env plus overrides."""
    from assemblyline_mcp.config import Settings
    from assemblyline_mcp.server import create_server

    def _make(**overrides: object) -> object:
        settings = Settings(**overrides)  # type: ignore[arg-type]
        return create_server(settings, enforce_admin_scope=False)

    return _make


@pytest.fixture
def server(make_server: Callable[..., object]) -> object:
    """A default MCP server wired to the mock AssemblyLine (admin tools off)."""
    return make_server()
