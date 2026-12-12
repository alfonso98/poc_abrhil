"""Azure Blob Storage adapter (story 07).

Rules this adapter keeps (they come from the Defender spike and the design):
- Never overwrites: every write is conditional (If-None-Match: *). An overwrite would trigger a new scan and could
  swap content under an existing verdict.
- Streams: memory stays flat whatever the file size (4 MiB blocks), size and SHA-256 are computed on the way through.
- Reads are conditional on the ETag registered at upload (If-Match), so a changed blob is never served.
- The path is always `{tenant_id}/{file_id}`, built by the service. Anything else is refused.
- Does not set metadata or tags after upload: the service identity has no tag-write permission by design.
- An outage or permission problem is a StorageError, never "blob missing".
"""

import hashlib
import io
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import IO, Any, BinaryIO, cast

from azure.core import MatchConditions
from azure.core.exceptions import AzureError, ResourceExistsError, ResourceModifiedError, ResourceNotFoundError
from azure.storage.blob import BlobClient, BlobServiceClient, ContainerClient

from app import config
from app.domain.errors import StartupError
from app.domain.ports import BlobProps, LimitExceeded, StorageError

BLOCK_BYTES = 4 * 1024 * 1024
SCAN_RESULT_TAG = "Malware Scanning scan result"
_PATH = re.compile(r"^[A-Za-z0-9_.@\-]{1,64}/[0-9a-f\-]{36}$")
# Azurite's published development account. Not a secret: the emulator only listens on localhost.
_EMULATOR_ACCOUNT = "devstoreaccount1"
_EMULATOR_KEY = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="


@contextmanager
def _storage_errors(passthrough: tuple[int, ...] = ()) -> Iterator[None]:
    """Cloud failures leave the adapter as StorageError, so no caller needs to know the Azure SDK.

    `passthrough` lists the HTTP statuses the caller handles itself (404 "not there", 409 "already exists",
    412 "content changed"): those errors are re-raised untouched. Everything else, an outage included,
    becomes a StorageError.
    """
    try:
        yield
    except (StorageError, LimitExceeded, FileExistsError):
        raise
    except AzureError as exc:
        status = getattr(exc, "status_code", None)
        if status in passthrough:
            raise
        raise StorageError(f"storage call failed ({type(exc).__name__}, status {status})") from None


class _Metered:
    """Wraps the incoming stream: counts bytes, hashes them and stops at the limit. Reads only what the SDK asks for."""

    def __init__(self, src: BinaryIO, max_bytes: int) -> None:
        self._src, self._max = src, max_bytes
        self.size = 0
        self.digest = hashlib.sha256()

    def read(self, size: int = -1) -> bytes:
        chunk = self._src.read(BLOCK_BYTES if size is None or size < 0 else size)
        self.size += len(chunk)
        if self.size > self._max:
            raise LimitExceeded()
        self.digest.update(chunk)
        return chunk


class _RangeReader(io.RawIOBase):
    """Seekable read handle over a blob, fetched in ranges (the zip check only needs the end and a few headers)."""

    def __init__(self, blob: BlobClient, size: int, etag: str) -> None:
        self._blob, self._size, self._etag, self._pos = blob, size, etag, 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        base = {io.SEEK_SET: 0, io.SEEK_CUR: self._pos, io.SEEK_END: self._size}[whence]
        self._pos = max(0, base + offset)
        return self._pos

    def readinto(self, buffer: Any) -> int:
        n = min(len(buffer), self._size - self._pos)
        if n <= 0:
            return 0
        with _storage_errors():
            data = self._blob.download_blob(
                offset=self._pos, length=n, etag=self._etag, match_condition=MatchConditions.IfNotModified
            ).readall()
        buffer[: len(data)] = data
        self._pos += len(data)
        return len(data)


class AzureBlobStore:
    def __init__(self, container: ContainerClient) -> None:
        self._container = container

    @classmethod
    def from_settings(cls, environment: str = config.ENVIRONMENT, **client_kwargs: Any) -> "AzureBlobStore":
        url = config.AZURE_STORAGE_ACCOUNT_URL
        if not url:
            raise StartupError("AZURE_STORAGE_ACCOUNT_URL is not set.")
        mode = config.AZURE_AUTH
        if mode == "emulator":
            if environment == "production":
                raise StartupError("AZURE_AUTH=emulator is refused in production.")
            credential: Any = {"account_name": _EMULATOR_ACCOUNT, "account_key": _EMULATOR_KEY}
        elif mode in ("workload_identity", "default"):
            from azure.identity import DefaultAzureCredential, WorkloadIdentityCredential

            credential = WorkloadIdentityCredential() if mode == "workload_identity" else DefaultAzureCredential()
        else:
            raise StartupError(f"Unknown AZURE_AUTH '{mode}'. Use workload_identity, default or emulator.")
        return cls.connect(url, config.AZURE_STORAGE_CONTAINER, credential, **client_kwargs)

    @classmethod
    def connect(cls, account_url: str, container: str, credential: Any, **client_kwargs: Any) -> "AzureBlobStore":
        service = BlobServiceClient(
            account_url,
            credential=credential,
            max_block_size=BLOCK_BYTES,
            max_single_put_size=BLOCK_BYTES,  # small files are one request, big ones are 4 MiB blocks
            **client_kwargs,
        )
        return cls(service.get_container_client(container))

    # ------------------------------------------------------------------ helpers
    def _blob(self, blob_path: str) -> BlobClient:
        if not _PATH.match(blob_path) or set(blob_path.partition("/")[0]) == {"."}:
            raise ValueError("blob path must be '{tenant_id}/{file_id}'")
        return self._container.get_blob_client(blob_path)

    # ------------------------------------------------------------------ BlobStore
    def write_stream(self, blob_path: str, src: BinaryIO, max_bytes: int, original_name: str) -> BlobProps:
        blob = self._blob(blob_path)
        metered = _Metered(src, max_bytes)
        try:
            with _storage_errors(passthrough=(409, 412)):
                result = blob.upload_blob(cast(IO[bytes], metered), overwrite=False, max_concurrency=1)
        except (ResourceExistsError, ResourceModifiedError):  # If-None-Match: * failed, the blob is already there
            raise FileExistsError(blob_path) from None
        return BlobProps(
            etag=result["etag"],
            size=metered.size,
            sha256=metered.digest.hexdigest(),
            last_modified=result["last_modified"],
        )

    def get_properties(self, blob_path: str) -> BlobProps | None:
        blob = self._blob(blob_path)
        try:
            with _storage_errors(passthrough=(404,)):
                p = blob.get_blob_properties()
        except ResourceNotFoundError:
            return None
        return BlobProps(etag=p.etag, size=p.size, sha256="", last_modified=p.last_modified)

    def open_if_etag(self, blob_path: str, etag: str) -> Iterator[bytes] | None:
        blob = self._blob(blob_path)
        try:
            with _storage_errors(passthrough=(404, 412)):
                downloader = blob.download_blob(etag=etag, match_condition=MatchConditions.IfNotModified)
        except (ResourceNotFoundError, ResourceModifiedError):  # missing, or changed since upload
            return None

        def chunks() -> Iterator[bytes]:
            with _storage_errors():
                yield from downloader.chunks()

        return chunks()

    def open_binary(self, blob_path: str) -> BinaryIO:
        blob = self._blob(blob_path)
        try:
            with _storage_errors(passthrough=(404,)):
                p = blob.get_blob_properties()
        except ResourceNotFoundError:
            raise FileNotFoundError(blob_path) from None
        return cast(BinaryIO, io.BufferedReader(_RangeReader(blob, p.size, p.etag), buffer_size=1024 * 1024))

    def delete(self, blob_path: str) -> None:
        blob = self._blob(blob_path)
        try:
            with _storage_errors(passthrough=(404,)):
                blob.delete_blob(delete_snapshots="include")
        except ResourceNotFoundError:
            return

    # ------------------------------------------------------------------ tags (read only)
    def get_tags(self, blob_path: str) -> dict[str, str]:
        blob = self._blob(blob_path)
        try:
            with _storage_errors(passthrough=(404,)):
                return dict(blob.get_blob_tags())
        except ResourceNotFoundError:
            return {}


class AzureScanReader:
    """Reads the verdict Defender for Storage writes as a blob index tag (story 10 normalizes it)."""

    def __init__(self, store: AzureBlobStore) -> None:
        self._store = store

    def get_scan_tag(self, blob_path: str) -> str | None:
        return self._store.get_tags(blob_path).get(SCAN_RESULT_TAG)
