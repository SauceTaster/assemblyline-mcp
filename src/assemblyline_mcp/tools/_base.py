"""Helpers shared by the tool modules."""

from __future__ import annotations

from typing import TYPE_CHECKING, cast

from fastmcp import Context

if TYPE_CHECKING:
    from assemblyline_mcp.client import AsyncALClient
    from assemblyline_mcp.config import Settings


def al(ctx: Context) -> AsyncALClient:
    """Return the shared :class:`AsyncALClient` from the lifespan context."""
    return cast("AsyncALClient", ctx.lifespan_context["al"])


def settings_of(ctx: Context) -> Settings:
    """Return the active :class:`Settings` from the lifespan context."""
    return cast("Settings", ctx.lifespan_context["settings"])
