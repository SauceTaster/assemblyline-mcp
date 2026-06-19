"""Tool registration.

``register_all`` wires every tool group onto a FastMCP server. Admin/destructive
tools are registered **only** when ``settings.allow_admin`` is true — when off,
they simply do not exist, which minimizes the blast radius exposed to an LLM.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from assemblyline_mcp.tools.alerts import register_alerts
from assemblyline_mcp.tools.analysis import register_analysis
from assemblyline_mcp.tools.files import register_files
from assemblyline_mcp.tools.search import register_search
from assemblyline_mcp.tools.submission import register_submission
from assemblyline_mcp.tools.system import register_system

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from assemblyline_mcp.config import Settings

__all__ = ["register_all"]


def register_all(mcp: FastMCP, settings: Settings) -> None:
    """Register all tool groups; admin tools only when explicitly allowed."""
    register_submission(mcp)
    register_search(mcp)
    register_files(mcp)
    register_alerts(mcp)
    register_system(mcp)
    register_analysis(mcp)
    if settings.allow_admin:
        from assemblyline_mcp.tools.admin import register_admin

        register_admin(mcp)
