"""Shared MCP tool annotations and tags.

The classification → annotation mapping lets MCP clients reason about the blast
radius of each tool (e.g. surface a confirmation prompt for destructive ones):

| class | readOnlyHint | destructiveHint | idempotentHint | tag     |
|-------|--------------|-----------------|----------------|---------|
| READ  | True         | False           | True           | read    |
| WRITE | False        | False           | (varies)       | write   |
| ADMIN | False        | True            | False          | admin   |

Every tool talks to an external AssemblyLine instance, so ``openWorldHint`` is
always True.
"""

from __future__ import annotations

from mcp.types import ToolAnnotations

TAG_READ = "read"
TAG_WRITE = "write"
TAG_ADMIN = "admin"


def read(title: str) -> ToolAnnotations:
    """Annotations for a safe, read-only tool."""
    return ToolAnnotations(
        title=title,
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )


def write(title: str, *, idempotent: bool = False) -> ToolAnnotations:
    """Annotations for a state-changing but non-destructive tool."""
    return ToolAnnotations(
        title=title,
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=idempotent,
        openWorldHint=True,
    )


def admin(title: str) -> ToolAnnotations:
    """Annotations for a destructive / privileged tool (gated behind AL_ALLOW_ADMIN)."""
    return ToolAnnotations(
        title=title,
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=False,
        openWorldHint=True,
    )
