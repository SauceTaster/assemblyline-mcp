"""The HTTP admin-scope middleware contract (server.py:_admin_middleware).

This locks the security-critical layer-2 path that ships in production but is not
otherwise exercised (the in-memory/self-test paths pass enforce_admin_scope=False).
"""

from __future__ import annotations

from assemblyline_mcp.config import Settings
from assemblyline_mcp.server import _admin_middleware


def test_admin_middleware_attached_when_admin_allowed() -> None:
    middleware = _admin_middleware(Settings(allow_admin=True))
    assert middleware is not None
    assert len(middleware) == 1  # fails loudly if the import silently returns None
    from fastmcp.server.middleware import AuthMiddleware

    assert isinstance(middleware[0], AuthMiddleware)


def test_admin_middleware_absent_when_admin_disallowed() -> None:
    assert _admin_middleware(Settings(allow_admin=False)) is None
