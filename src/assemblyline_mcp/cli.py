"""Command-line interface: ``serve``, ``selftest``, ``doctor``, ``version``."""

from __future__ import annotations

import contextlib
import sys
from typing import Any, cast

import typer

from assemblyline_mcp import __version__

app = typer.Typer(
    add_completion=False,
    no_args_is_help=False,
    help="AssemblyLine 4 MCP server — file triage and malware analysis over the Model Context Protocol.",
)

_VALID_TRANSPORTS = {"stdio", "http", "streamable-http"}


@app.command()
def serve(
    transport: str | None = typer.Option(
        None, "--transport", "-t", help="Transport: stdio | http | streamable-http (default: AL_TRANSPORT or stdio)."
    ),
    host: str | None = typer.Option(None, "--host", help="Bind host for http transport."),
    port: int | None = typer.Option(None, "--port", "-p", help="Bind port for http transport."),
    path: str | None = typer.Option(None, "--path", help="URL path for http transport."),
    allow_admin: bool | None = typer.Option(
        None, "--allow-admin/--no-allow-admin", help="Register admin/destructive tools (overrides AL_ALLOW_ADMIN)."
    ),
) -> None:
    """Run the MCP server."""
    from assemblyline_mcp.config import Settings
    from assemblyline_mcp.server import create_server

    settings = Settings()

    chosen = (transport or settings.transport).lower()
    if chosen not in _VALID_TRANSPORTS:
        typer.echo(f"Invalid transport {chosen!r}; choose one of {sorted(_VALID_TRANSPORTS)}.", err=True)
        raise typer.Exit(2)
    if chosen == "streamable-http":
        chosen = "http"

    if allow_admin is not None:
        settings.allow_admin = allow_admin

    server = create_server(settings)

    run_kwargs: dict[str, Any] = {}
    if chosen == "http":
        if host is not None:
            settings.host = host
        if port is not None:
            settings.port = port
        if path is not None:
            settings.path = path
        # The http transport has no built-in auth for read/write tools. Refuse to
        # bind a non-loopback address unless the operator explicitly opts in.
        if not settings.is_loopback_host() and not settings.allow_insecure_bind:
            typer.echo(
                f"Refusing to bind the http transport to non-loopback host {settings.host!r} without "
                "authentication. Front it with an auth-enforcing reverse proxy, or set "
                "AL_ALLOW_INSECURE_BIND=true to override.",
                err=True,
            )
            raise typer.Exit(3)
        run_kwargs = {"host": settings.host, "port": settings.port, "path": settings.path}
        typer.echo(
            f"Starting AssemblyLine MCP (http) on http://{settings.host}:{settings.port}{settings.path}",
            err=True,
        )
    else:
        typer.echo("Starting AssemblyLine MCP (stdio)", err=True)

    with contextlib.suppress(KeyboardInterrupt):  # pragma: no cover
        server.run(transport=cast(Any, chosen), **run_kwargs)


@app.command()
def selftest(
    write: bool = typer.Option(False, "--write", help="Also exercise write tools against the mock."),
    admin: bool = typer.Option(False, "--admin", help="Also exercise admin/destructive tools against the mock."),
) -> None:
    """Run the built-in end-to-end self-test against an in-process mock AssemblyLine."""
    from assemblyline_mcp.selftest import run_selftest

    raise typer.Exit(run_selftest(include_write=write, include_admin=admin))


@app.command()
def doctor() -> None:
    """Validate configuration and connectivity to a real AssemblyLine instance."""
    from assemblyline_mcp.doctor import run_doctor

    raise typer.Exit(run_doctor())


@app.command()
def version() -> None:
    """Print the server version."""
    typer.echo(f"assemblyline-mcp {__version__}")


def main() -> None:
    """Console-script entry point. Bare invocation defaults to ``serve``."""
    if len(sys.argv) == 1:
        sys.argv.append("serve")
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
