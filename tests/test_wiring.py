"""The adapter safeguards (decision Q13): fakes never run in production."""

import sys

import pytest

from app.domain.errors import StartupError
from app.wiring import build_ports


def test_production_refuses_fake_adapters() -> None:
    with pytest.raises(StartupError, match="Refusing to start in production"):
        build_ports(environment="production")


def test_production_names_every_fake_adapter() -> None:
    with pytest.raises(StartupError, match="identity, storage, scan"):
        build_ports(environment="production")


def test_real_adapters_are_not_built_yet() -> None:
    with pytest.raises(StartupError, match="not implemented yet"):
        build_ports(environment="production", identity_adapter="azure", storage_adapter="azure", scan_adapter="azure")


def test_unknown_adapter_name_is_refused() -> None:
    with pytest.raises(StartupError, match="Unknown storage adapter"):
        build_ports(environment="local", storage_adapter="s3")


def test_missing_fakes_package_gives_a_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """The production image is built without app/adapters/fakes."""
    monkeypatch.setitem(sys.modules, "app.adapters.fakes.identity", None)
    with pytest.raises(StartupError, match="not in this build"):
        build_ports(environment="local")


def test_local_build_uses_fakes() -> None:
    ports = build_ports(environment="local")
    assert type(ports.identity).__name__ == "FakeIdentityProvider"
