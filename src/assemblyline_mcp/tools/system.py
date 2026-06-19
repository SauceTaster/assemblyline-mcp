"""System, help, and identity tools."""

from __future__ import annotations

from typing import Annotated, Any

from fastmcp import Context, FastMCP
from pydantic import Field

from assemblyline_mcp.annotations import TAG_READ, read
from assemblyline_mcp.tools._base import al


def register_system(mcp: FastMCP) -> None:
    @mcp.tool(name="al_whoami", annotations=read("Current user identity"), tags={TAG_READ})
    async def al_whoami(ctx: Context) -> dict[str, Any]:
        """Get the authenticated user's identity, roles, and server configuration."""
        return await al(ctx).run(lambda c: c.user.whoami())

    @mcp.tool(name="al_user_quotas", annotations=read("User quotas"), tags={TAG_READ})
    async def al_user_quotas(
        ctx: Context,
        username: Annotated[str | None, Field(description="Username (defaults to the current user).")] = None,
    ) -> dict[str, Any]:
        """Get the daily API and submission quotas for a user."""
        client = al(ctx)
        target = username or client.current_user
        return await client.run(lambda c: c.user.quotas(target))

    @mcp.tool(name="al_help_configuration", annotations=read("Server configuration"), tags={TAG_READ})
    async def al_help_configuration(ctx: Context) -> dict[str, Any]:
        """Get the server configuration map (limits, service categories, stages, ...)."""
        return await al(ctx).run(lambda c: c.help.configuration())

    @mcp.tool(name="al_help_constants", annotations=read("Server constants"), tags={TAG_READ})
    async def al_help_constants(ctx: Context) -> dict[str, Any]:
        """Get server constants (priorities, file types, tag types)."""
        return await al(ctx).run(lambda c: c.help.constants())

    @mcp.tool(name="al_help_classification", annotations=read("Classification definition"), tags={TAG_READ})
    async def al_help_classification(ctx: Context) -> dict[str, Any]:
        """Get the classification engine definition (levels, groups, required markings)."""
        return await al(ctx).run(lambda c: c.help.classification_definition())

    @mcp.tool(name="al_heuristics", annotations=read("Get a heuristic"), tags={TAG_READ})
    async def al_heuristics(
        ctx: Context,
        heuristic_id: Annotated[str, Field(description="Heuristic ID, e.g. 'AV.HEUR.1'.")],
    ) -> dict[str, Any]:
        """Get a heuristic definition by its ID."""
        return await al(ctx).run(lambda c: c.heuristics(heuristic_id))
