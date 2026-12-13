"""Ports: what the domain needs from the outside world. Adapters implement them.

Real adapters (Knox, Azure Blob, Defender) arrive in later stories; today only the fake ones exist,
in `app.adapters.fakes`, which is never shipped to production (see `app.wiring`).
"""

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import BinaryIO, Protocol

from .identity import Identity
from .scan import ScanLogEntry, ScanResult


class LimitExceeded(Exception):
    """Raised by a storage adapter when the stream is larger than the allowed size."""


class StorageError(OSError):
    """The storage service could not be reached or refused the call (outage, throttling, permissions).

    Different from "the blob is not there" (None / FileNotFoundError): callers must never read an outage as a
    content change.
    """


@dataclass(frozen=True)
class BlobProps:
    etag: str
    size: int
    sha256: str
    last_modified: datetime | None = None  # when the content was last written (story 10: stale verdicts)


class IdentityProvider(Protocol):
    def validate(self, token: str, tenant_id: str) -> Identity:
        """Return the caller or raise ApiError (401 invalid token, 403 tenant mismatch)."""
        ...


class BlobStore(Protocol):
    def write_stream(self, blob_path: str, src: BinaryIO, max_bytes: int, original_name: str) -> BlobProps:
        """Stream to storage, counting bytes and stopping at the limit. Never overwrites.

        `original_name` is informational only; fakes use it to simulate scan outcomes.
        """
        ...

    def get_properties(self, blob_path: str) -> BlobProps | None: ...

    def open_if_etag(self, blob_path: str, etag: str) -> Iterator[bytes] | None:
        """Conditional read: None when the content no longer matches the registered ETag."""
        ...

    def delete(self, blob_path: str) -> None: ...


class ScanResultReader(Protocol):
    def get_scan_result(self, blob_path: str) -> ScanResult | None:
        """The scanner's verdict in the service's own terms. None: no verdict yet (or the blob is gone).

        Raises StorageError when the storage cannot be reached: that is not a verdict and not a missing one.
        """
        ...


class ScanLogError(OSError):
    """The scan log could not be queried (outage, permissions, throttling). Not the same as "no row"."""


class ScanLogReader(Protocol):
    def find_scans(self, blob_path: str, etag: str) -> list[ScanLogEntry]:
        """Log rows for this blob at exactly this ETag, newest last. Empty: the log has nothing for it (yet).

        Raises ScanLogError when the log cannot be read.
        """
        ...


@dataclass(frozen=True)
class Ports:
    identity: IdentityProvider
    storage: BlobStore
    scan: ScanResultReader
    scan_log: ScanLogReader | None = None  # None: cross-check off (local and demo only, refused in production)
