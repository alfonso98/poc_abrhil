"""Ports: what the domain needs from the outside world. Adapters implement them.

Real adapters (Knox, Azure Blob, Defender) arrive in later stories; today only the fake ones exist,
in `app.adapters.fakes`, which is never shipped to production (see `app.wiring`).
"""

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import BinaryIO, Protocol

from .identity import Identity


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

    def open_binary(self, blob_path: str) -> BinaryIO:
        """Seekable read handle, used by the upload-time archive check (story 09 replaces it)."""
        ...

    def delete(self, blob_path: str) -> None: ...


class ScanResultReader(Protocol):
    def get_scan_tag(self, blob_path: str) -> str | None:
        """Raw verdict written by the scanner. None means no verdict yet."""
        ...


@dataclass(frozen=True)
class Ports:
    identity: IdentityProvider
    storage: BlobStore
    scan: ScanResultReader
