"""FastMCP server construction for AssemblyLine 4."""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator
from typing import Any

from fastmcp import FastMCP

from assemblyline_mcp import __version__
from assemblyline_mcp.client import AsyncALClient
from assemblyline_mcp.config import Settings
from assemblyline_mcp.tools import register_all

INSTRUCTIONS = """\
Tools for AssemblyLine 4 — a file-triage and malware-analysis platform.

Use these tools to submit files/hashes/URLs for analysis (al_submit, al_ingest),
inspect submissions and their results (al_submission*, al_file_*), search across
AssemblyLine indices with Lucene (al_search*), and triage alerts (al_alert*).

Safety notes:
- Tools annotated read-only never modify AssemblyLine state.
- al_file_download returns base64 bytes only; it never executes a sample.
- Destructive/admin tools are available only when the server is started with
  AL_ALLOW_ADMIN=true.
"""


def create_server(settings: Settings | None = None, *, enforce_admin_scope: bool = True) -> FastMCP:
    """Build a configured FastMCP server.

    The AssemblyLine client is created once in the lifespan (performing the
    connection handshake at startup), shared with every tool via the lifespan
    context, and closed on shutdown.

    ``enforce_admin_scope`` attaches the HTTP ``admin``-scope middleware; the
    in-memory self-test disables it because it has no auth context.
    """
    settings = settings or Settings()

    @contextlib.asynccontextmanager
    async def lifespan(server: FastMCP) -> AsyncIterator[dict[str, Any]]:
        client = await AsyncALClient.create(settings)
        try:
            yield {"al": client, "settings": settings}
        finally:
            await client.aclose()

    middleware = _admin_middleware(settings) if enforce_admin_scope else None

    server = FastMCP(
        name="AssemblyLine",
        instructions=INSTRUCTIONS,
        version=__version__,
        lifespan=lifespan,
        mask_error_details=settings.mask_error_details,
        middleware=middleware,
    )
    register_all(server, settings)
    return server


def _admin_middleware(settings: Settings) -> list[Any] | None:
    """On HTTP transports, require the ``admin`` scope for admin-tagged tools.

    This is belt-and-suspenders: admin tools are not even registered unless
    ``AL_ALLOW_ADMIN`` is set, but if they are, a networked deployment should
    still require an ``admin``-scoped token to call them.
    """
    if not settings.allow_admin:
        return None
    try:
        from fastmcp.server.auth import restrict_tag
        from fastmcp.server.middleware import AuthMiddleware
    except Exception:  # pragma: no cover - older/newer FastMCP without these helpers
        return None
    return [AuthMiddleware(auth=restrict_tag("admin", scopes=["admin"]))]


# Module-level instance for `fastmcp run src/assemblyline_mcp/server.py` and the
# MCP Inspector. Construction never touches the network; the connection is made
# lazily by the lifespan when the server actually starts.
mcp = create_server()
