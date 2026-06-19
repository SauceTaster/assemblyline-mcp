"""Unit tests for the Settings model."""

from __future__ import annotations

import pytest

from assemblyline_mcp.config import Settings


def test_base_url_strips_trailing_slash() -> None:
    assert Settings(url="https://al.example.org/").base_url == "https://al.example.org"


def test_base_url_none_when_unset() -> None:
    assert Settings().base_url is None


def test_auth_kwargs_prefers_apikey() -> None:
    s = Settings(apikey_user="analyst", apikey="kn:secret", username="u", password="p")
    assert s.auth_kwargs() == {"apikey": ("analyst", "kn:secret")}


def test_auth_kwargs_password() -> None:
    s = Settings(username="u", password="p")
    assert s.auth_kwargs() == {"auth": ("u", "p")}


def test_has_auth_false_when_partial() -> None:
    assert Settings(apikey_user="only-user").has_auth() is False


def test_validate_connection_requires_url_and_auth() -> None:
    with pytest.raises(ValueError, match="AL_URL is not set"):
        Settings(apikey_user="u", apikey="k").validate_connection()
    with pytest.raises(ValueError, match="no credentials"):
        Settings(url="https://al.example.org").validate_connection()


def test_validate_connection_passes_when_complete() -> None:
    Settings(url="https://al.example.org", apikey_user="u", apikey="k").validate_connection()


def test_is_loopback_host() -> None:
    assert Settings(host="127.0.0.1").is_loopback_host() is True
    assert Settings(host="localhost").is_loopback_host() is True
    assert Settings(host="::1").is_loopback_host() is True
    assert Settings(host="0.0.0.0").is_loopback_host() is False
    assert Settings(host="10.0.0.5").is_loopback_host() is False


def test_dual_credentials_warns(caplog: pytest.LogCaptureFixture) -> None:
    settings = Settings(url="https://al.example.org", apikey_user="u", apikey="k", username="x", password="y")
    with caplog.at_level("WARNING", logger="assemblyline_mcp"):
        settings.validate_connection()
    assert any("ignoring the username/password" in r.message for r in caplog.records)
    # API key still wins.
    assert settings.auth_kwargs() == {"apikey": ("u", "k")}


def test_reads_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AL_URL", "https://env.example.org")
    monkeypatch.setenv("AL_ALLOW_ADMIN", "true")
    s = Settings()
    assert s.base_url == "https://env.example.org"
    assert s.allow_admin is True
