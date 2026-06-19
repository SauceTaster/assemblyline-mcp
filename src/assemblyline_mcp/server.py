"""FastMCP server construction for AssemblyLine 4."""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator
from typing import Any

from fastmcp import FastMCP

from assemblyline_mcp import __version__
from assemblyline_mcp.client import AsyncALClient
from assemblyline_mcp.config import Settings
from assemblyline_mcp.prompts import register_prompts
from assemblyline_mcp.tools import register_all

INSTRUCTIONS = """\
Tools for AssemblyLine 4 — a file-triage and malware-analysis platform.

Start here for triage: **al_analyze** submits a file/hash/URL, waits for analysis,
and returns a concise verdict digest (verdict, flagged services, heuristics, AV
hits, network IOCs, children). For an existing submission use al_submission_digest;
extract indicators with al_submission_iocs; pivot on a hash/domain/IP/URL with
al_find_related. The guided prompts (triage_file, investigate_hash, review_alert)
encode these workflows and AssemblyLine's scoring semantics.

Lower-level tools remain for full control: al_submit/al_ingest, the raw
al_submission*/al_file_* views, Lucene search (al_search*), and alert triage
(al_alert*).

Scoring: verdicts come from max_score vs the deployment's thresholds (see the
digest's verdict field); negative scores are safelisted. Don't hard-code score bands.

Safety:
- Read-only tools never modify AssemblyLine state.
- al_file_download returns base64 bytes only; it never executes a sample.
- Destructive/admin tools exist only when started with AL_ALLOW_ADMIN=true.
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
    register_prompts(server)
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
