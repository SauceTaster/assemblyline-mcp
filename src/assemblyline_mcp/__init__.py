"""assemblyline-mcp — a Model Context Protocol server for AssemblyLine 4."""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["__version__", "create_server", "main", "mcp"]


def __getattr__(name: str) -> object:
    # Lazy re-exports so that ``import assemblyline_mcp`` stays cheap and does not
    # pull in FastMCP / the AssemblyLine client unless actually needed.
    if name in {"create_server", "mcp"}:
        from assemblyline_mcp import server

        return getattr(server, name)
    if name == "main":
        from assemblyline_mcp.cli import main

        return main
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
