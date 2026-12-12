"""Composition root: builds the adapters the service runs with.

Decision Q13 (second safeguard for the scan bypass): fake adapters are loaded by name, only outside
production, and the production image is built without them. The service refuses to start in production
with any adapter that is not a real one.

Identity has no fake: the simplified `jwt` adapter (story 05) is real signed-token validation, and `knox` arrives
when the Knox endpoint and documentation are available.
"""

import importlib
from typing import Any

from . import config
from .adapters.jwt_identity import LocalJwtIdentityProvider, check_secret
from .domain.errors import StartupError
from .domain.ports import IdentityProvider, Ports

FAKES_MODULE = "app.adapters.fakes"
IDENTITY_ADAPTERS = ("jwt", "knox")
STORAGE_ADAPTERS = ("fake", "azure")
SCAN_ADAPTERS = ("fake", "azure")


def _fake_storage() -> Any:
    try:
        return importlib.import_module(f"{FAKES_MODULE}.storage")
    except ImportError as exc:
        raise StartupError(
            "A fake adapter was requested, but the fakes package is not in this build. "
            "Set the adapters to a real implementation."
        ) from exc


def _build_identity(name: str, environment: str) -> IdentityProvider:
    if name == "knox":
        raise StartupError("Identity adapter 'knox' is not implemented yet (waiting for the Knox endpoint and docs).")
    return LocalJwtIdentityProvider(check_secret(config.IDENTITY_JWT_SECRET, production=environment == "production"))


def build_ports(
    environment: str = config.ENVIRONMENT,
    identity_adapter: str = config.IDENTITY_ADAPTER,
    storage_adapter: str = config.STORAGE_ADAPTER,
    scan_adapter: str = config.SCAN_ADAPTER,
) -> Ports:
    allowed = {
        "identity": (identity_adapter, IDENTITY_ADAPTERS),
        "storage": (storage_adapter, STORAGE_ADAPTERS),
        "scan": (scan_adapter, SCAN_ADAPTERS),
    }
    for kind, (name, options) in allowed.items():
        if name not in options:
            raise StartupError(f"Unknown {kind} adapter '{name}'. Use one of: {', '.join(options)}.")
    fake_kinds = [kind for kind, (name, _) in allowed.items() if name == "fake"]
    if environment == "production" and fake_kinds:
        raise StartupError(f"Refusing to start in production with fake adapters: {', '.join(fake_kinds)}.")

    identity = _build_identity(identity_adapter, environment)
    for kind, story in (("storage", "story 07"), ("scan", "story 10")):
        if allowed[kind][0] == "azure":
            raise StartupError(f"{kind.capitalize()} adapter 'azure' is not implemented yet ({story}).")

    fakes = _fake_storage()
    store = fakes.FakeBlobStore()
    return Ports(identity=identity, storage=store, scan=fakes.FakeScanReader(store))
