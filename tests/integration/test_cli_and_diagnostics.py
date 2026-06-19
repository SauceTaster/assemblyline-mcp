"""Tests for the CLI, the built-in self-test, and the doctor diagnostics.

These are synchronous tests on purpose: ``run_selftest`` drives ``asyncio.run``
internally and cannot be called from within a running event loop.
"""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from assemblyline_mcp.cli import app

runner = CliRunner()


def test_version_command() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "assemblyline-mcp" in result.output


def test_invalid_transport_is_rejected(al_env: str) -> None:
    result = runner.invoke(app, ["serve", "--transport", "bogus"])
    assert result.exit_code == 2
    assert "Invalid transport" in result.output


def test_non_loopback_http_bind_refused_without_optin(al_env: str) -> None:
    result = runner.invoke(app, ["serve", "--transport", "http", "--host", "0.0.0.0"])
    assert result.exit_code == 3
    assert "Refusing to bind" in result.output


def test_selftest_passes() -> None:
    from assemblyline_mcp.selftest import run_selftest

    assert run_selftest() == 0


def test_selftest_with_write_and_admin() -> None:
    from assemblyline_mcp.selftest import run_selftest

    assert run_selftest(include_write=True, include_admin=True) == 0


def test_doctor_healthy_against_mock(al_env: str) -> None:
    from assemblyline_mcp.doctor import run_doctor

    assert run_doctor() == 0


def test_doctor_unhealthy_without_config() -> None:
    from assemblyline_mcp.doctor import run_doctor

    # The autouse fixture clears all AL_* vars, so nothing is configured.
    assert run_doctor() == 1


@pytest.mark.parametrize("command", ["doctor", "version"])
def test_cli_commands_exit_cleanly(command: str, al_env: str) -> None:
    result = runner.invoke(app, [command])
    assert result.exit_code in (0, 1)
