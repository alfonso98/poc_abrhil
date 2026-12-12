"""The adapter safeguards (decision Q13): fakes never run in production."""

import sys

import pytest

from app import config
from app.domain.errors import StartupError
from app.wiring import build_ports


def test_production_refuses_fake_adapters() -> None:
    with pytest.raises(StartupError, match="Refusing to start in production"):
        build_ports(environment="production")


def test_production_names_every_fake_adapter() -> None:
    with pytest.raises(StartupError, match="storage, scan"):
        build_ports(environment="production")


def test_real_adapters_are_not_built_yet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "IDENTITY_JWT_SECRET", "p" * 40)
    with pytest.raises(StartupError, match="not implemented yet"):
        build_ports(environment="production", storage_adapter="azure", scan_adapter="azure")
    with pytest.raises(StartupError, match="knox"):
        build_ports(environment="local", identity_adapter="knox")


def test_unknown_adapter_name_is_refused() -> None:
    with pytest.raises(StartupError, match="Unknown storage adapter"):
        build_ports(environment="local", storage_adapter="s3")
    with pytest.raises(StartupError, match="Unknown identity adapter"):
        build_ports(environment="local", identity_adapter="fake")  # the static demo tokens are gone


def test_missing_fakes_package_gives_a_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """The production image is built without app/adapters/fakes."""
    monkeypatch.setitem(sys.modules, "app.adapters.fakes.storage", None)
    with pytest.raises(StartupError, match="not in this build"):
        build_ports(environment="local")


def test_local_build_uses_the_signed_token_adapter() -> None:
    ports = build_ports(environment="local")
    assert type(ports.identity).__name__ == "LocalJwtIdentityProvider"


def test_identity_secret_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "IDENTITY_JWT_SECRET", None)
    with pytest.raises(StartupError, match="not set"):
        build_ports(environment="local")
    monkeypatch.setattr(config, "IDENTITY_JWT_SECRET", "too-short")
    with pytest.raises(StartupError, match="at least 32"):
        build_ports(environment="local")
    monkeypatch.setattr(config, "IDENTITY_JWT_SECRET", "dev-" + "x" * 40)
    build_ports(environment="local")
    with pytest.raises(StartupError, match="development IDENTITY_JWT_SECRET"):
        # a fake storage would be refused first, so check the secret rule through the identity builder directly
        from app.wiring import _build_identity

        _build_identity("jwt", "production")
