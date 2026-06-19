"""Admin / destructive tools.

These are registered **only** when ``AL_ALLOW_ADMIN=true``. Every tool here is
marked ``destructiveHint=True`` and tagged ``admin`` so that, on the HTTP
transport, an ``AuthMiddleware`` can additionally require the ``admin`` scope.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastmcp import Context, FastMCP
from pydantic import Field

from assemblyline_mcp.annotations import TAG_ADMIN, TAG_WRITE, admin
from assemblyline_mcp.tools._base import al

_TAGS = {TAG_ADMIN, TAG_WRITE}


def register_admin(mcp: FastMCP) -> None:
    @mcp.tool(name="al_submission_delete", annotations=admin("Delete a submission"), tags=_TAGS)
    async def al_submission_delete(
        ctx: Context,
        sid: Annotated[str, Field(description="Submission ID to delete.")],
    ) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Delete a submission and its related records."""
        return await al(ctx).run(lambda c: c.submission.delete(sid))

    @mcp.tool(name="al_file_delete_from_filestore", annotations=admin("Delete file bytes"), tags=_TAGS)
    async def al_file_delete_from_filestore(
        ctx: Context,
        sha256: Annotated[str, Field(description="SHA256 of the file to purge from the filestore.")],
    ) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Delete a file's bytes from the filestore."""
        return await al(ctx).run(lambda c: c.file.delete_from_filestore(sha256))

    @mcp.tool(name="al_alert_remove_label", annotations=admin("Remove alert labels"), tags=_TAGS)
    async def al_alert_remove_label(
        ctx: Context,
        alert_id: Annotated[str, Field(description="Alert ID.")],
        labels: Annotated[list[str], Field(description="Labels to remove.")],
    ) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Remove one or more labels from an alert."""
        return await al(ctx).run(lambda c: c.alert.remove_label(alert_id, *labels))

    @mcp.tool(name="al_workflow_run", annotations=admin("Run a workflow"), tags=_TAGS)
    async def al_workflow_run(
        ctx: Context,
        workflow_id: Annotated[str, Field(description="Workflow ID to run across existing alerts.")],
    ) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Apply a workflow across all existing matching alerts."""
        return await al(ctx).run(lambda c: c.workflow.run(workflow_id))

    @mcp.tool(name="al_workflow_delete", annotations=admin("Delete a workflow"), tags=_TAGS)
    async def al_workflow_delete(
        ctx: Context,
        workflow_id: Annotated[str, Field(description="Workflow ID to delete.")],
    ) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Delete a workflow."""
        return await al(ctx).run(lambda c: c.workflow.delete(workflow_id))

    @mcp.tool(name="al_signature_change_status", annotations=admin("Change signature status"), tags=_TAGS)
    async def al_signature_change_status(
        ctx: Context,
        signature_id: Annotated[str, Field(description="Signature ID.")],
        status: Annotated[str, Field(description="New status, e.g. DEPLOYED/DISABLED.")],
    ) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Change the deployment status of a signature."""
        return await al(ctx).run(lambda c: c.signature.change_status(signature_id, status))

    @mcp.tool(name="al_signature_delete", annotations=admin("Delete a signature"), tags=_TAGS)
    async def al_signature_delete(
        ctx: Context,
        signature_id: Annotated[str, Field(description="Signature ID to delete.")],
    ) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Delete a signature."""
        return await al(ctx).run(lambda c: c.signature.delete(signature_id))

    @mcp.tool(name="al_badlist_delete", annotations=admin("Delete a badlist entry"), tags=_TAGS)
    async def al_badlist_delete(
        ctx: Context,
        badlist_id: Annotated[str, Field(description="Badlist entry ID to delete.")],
    ) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Delete a badlist entry."""
        return await al(ctx).run(lambda c: c.badlist.delete(badlist_id))

    @mcp.tool(name="al_safelist_delete", annotations=admin("Delete a safelist entry"), tags=_TAGS)
    async def al_safelist_delete(
        ctx: Context,
        safelist_id: Annotated[str, Field(description="Safelist entry ID to delete.")],
    ) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Delete a safelist entry."""
        return await al(ctx).run(lambda c: c.safelist.delete(safelist_id))

    @mcp.tool(name="al_service_delete", annotations=admin("Delete a service"), tags=_TAGS)
    async def al_service_delete(
        ctx: Context,
        service_name: Annotated[str, Field(description="Service name to remove from the registry.")],
    ) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Delete a service from the service registry."""
        return await al(ctx).run(lambda c: c.service.delete(service_name))

    @mcp.tool(name="al_system_set_message", annotations=admin("Set system message"), tags=_TAGS)
    async def al_system_set_message(
        ctx: Context,
        message: Annotated[dict[str, Any], Field(description="System message object (title, severity, message).")],
    ) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Set the global system banner message."""
        return await al(ctx).run(lambda c: c.system.set_system_message(message))

    @mcp.tool(name="al_system_clear_message", annotations=admin("Clear system message"), tags=_TAGS)
    async def al_system_clear_message(ctx: Context) -> dict[str, Any]:
        """[ADMIN/DESTRUCTIVE] Clear the global system banner message."""
        return await al(ctx).run(lambda c: c.system.clear_system_message())
