"""A runnable mock AssemblyLine server (uvicorn in a background thread).

Used by the ``selftest`` command and the test-suite fixtures. The official
``assemblyline-client`` uses ``requests`` (real sockets), so an in-process ASGI
transport is not enough — a real listening socket is required.
"""

from __future__ import annotations

import contextlib
import socket
import threading
import time
from collections.abc import Iterator

import uvicorn

from assemblyline_mcp.mock_al.app import app

__all__ = ["app", "free_port", "run_mock_al"]


def free_port() -> int:
    """Return an unused localhost TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _ThreadedUvicorn(uvicorn.Server):
    """A uvicorn server that runs in a daemon thread (no signal handlers)."""

    def install_signal_handlers(self) -> None:  # pragma: no cover - trivial override
        # Cannot install signal handlers off the main thread.
        pass

    @contextlib.contextmanager
    def run_in_thread(self) -> Iterator[None]:
        thread = threading.Thread(target=self.run, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10.0
            while not self.started:
                if time.monotonic() > deadline:  # pragma: no cover - startup guard
                    raise RuntimeError("mock AssemblyLine server failed to start in time")
                time.sleep(0.01)
            yield
        finally:
            self.should_exit = True
            thread.join(timeout=10.0)


@contextlib.contextmanager
def run_mock_al(host: str = "127.0.0.1", port: int | None = None) -> Iterator[str]:
    """Run the mock AssemblyLine server, yielding its base URL.

    >>> with run_mock_al() as url:
    ...     client = get_client(url, apikey=("admin", "fake-key"), verify=False)
    """
    port = port or free_port()
    config = uvicorn.Config(app, host=host, port=port, log_level="warning")
    server = _ThreadedUvicorn(config)
    with server.run_in_thread():
        yield f"http://{host}:{port}"
