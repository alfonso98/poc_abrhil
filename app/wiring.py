"""Composition root: builds the adapters the service runs with.

Decision Q13 (second safeguard for the scan bypass): fake adapters are loaded by name, only outside
production, and the production image is built without them. The service refuses to start in production
with any adapter that is not a real one.
"""

import importlib
from collections.abc import Callable
from typing import Any

from . import config
from .domain.errors import StartupError
from .domain.ports import Ports

FAKES_MODULE = "app.adapters.fakes"


def _fakes() -> tuple[Any, Any]:
    try:
        identity = importlib.import_module(f"{FAKES_MODULE}.identity")
        storage = importlib.import_module(f"{FAKES_MODULE}.storage")
    except ImportError as exc:
        raise StartupError(
            "A fake adapter was requested, but the fakes package is not in this build. "
            "Set the adapters to a real implementation."
        ) from exc
    return identity, storage


def _real_adapter_missing(kind: str, story: str) -> StartupError:
    return StartupError(f"{kind} adapter 'azure' is not implemented yet ({story}).")


def build_ports(
    environment: str = config.ENVIRONMENT,
    identity_adapter: str = config.IDENTITY_ADAPTER,
    storage_adapter: str = config.STORAGE_ADAPTER,
    scan_adapter: str = config.SCAN_ADAPTER,
) -> Ports:
    chosen = {"identity": identity_adapter, "storage": storage_adapter, "scan": scan_adapter}
    if environment == "production":
        fake_kinds = [kind for kind, name in chosen.items() if name == "fake"]
        if fake_kinds:
            raise StartupError(f"Refusing to start in production with fake adapters: {', '.join(fake_kinds)}.")
    for kind, name in chosen.items():
        if name not in ("fake", "azure"):
            raise StartupError(f"Unknown {kind} adapter '{name}'. Use 'fake' or 'azure'.")

    builders: dict[str, Callable[[], Any]] = {}
    if "fake" in chosen.values():
        fake_identity, fake_storage = _fakes()
        store = fake_storage.FakeBlobStore()
        builders = {
            "identity": fake_identity.FakeIdentityProvider,
            "storage": lambda: store,
            "scan": lambda: fake_storage.FakeScanReader(store),
        }
    stories = {"identity": "story 05", "storage": "story 07", "scan": "story 10"}
    parts: dict[str, Any] = {}
    for kind, name in chosen.items():
        if name == "fake":
            parts[kind] = builders[kind]()
        else:
            raise _real_adapter_missing(kind.capitalize(), stories[kind])
    return Ports(identity=parts["identity"], storage=parts["storage"], scan=parts["scan"])
