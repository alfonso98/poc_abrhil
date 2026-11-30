"""MOCK of Azure Blob Storage + Defender for Storage, on the local filesystem.

Same shape the real adapter will have: write a stream, read properties (ETag, size),
read index tags (the verdict), conditional read on ETag, delete.

Mock scan behaviour (so the demo is predictable):
- content containing the EICAR test string  -> "Malicious"
- file whose original name contains "stuck" -> no tag ever (shows SCAN_REVIEW_REQUIRED)
- everything else                           -> "No threats found" after MOCK_SCAN_DELAY_SECONDS
"""
import hashlib
import json
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .config import BLOB_ROOT, MOCK_SCAN_DELAY_SECONDS

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
CHUNK = 1024 * 1024


class LimitExceeded(Exception):
    pass


@dataclass
class BlobProps:
    etag: str
    size: int
    sha256: str


class MockBlobStore:
    def __init__(self, root: Path = BLOB_ROOT):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, blob_path: str) -> Path:
        # blob_path is always "{tenant_id}/{file_id}", built by the service, never from user input
        return self.root / blob_path

    def write_stream(self, blob_path: str, src: BinaryIO, max_bytes: int, never_scan: bool) -> BlobProps:
        """Stream to storage, counting bytes and stopping at the limit. Never overwrites."""
        path = self._path(blob_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            raise FileExistsError(blob_path)
        digest, size, head = hashlib.sha256(), 0, b""
        try:
            with open(path, "xb") as out:
                while chunk := src.read(CHUNK):
                    size += len(chunk)
                    if size > max_bytes:
                        raise LimitExceeded()
                    if len(head) < 4096:
                        head += chunk[: 4096 - len(head)]
                    digest.update(chunk)
                    out.write(chunk)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        etag = digest.hexdigest()[:32]  # stand-in for the Blob ETag
        content = path.read_bytes() if size <= 2 * CHUNK else head
        verdict = None if never_scan else ("Malicious" if EICAR in content else "No threats found")
        sidecar = {"ready_at": time.time() + MOCK_SCAN_DELAY_SECONDS, "verdict": verdict, "etag": etag}
        path.with_suffix(".tags.json").write_text(json.dumps(sidecar))
        return BlobProps(etag=etag, size=size, sha256=digest.hexdigest())

    def get_properties(self, blob_path: str) -> BlobProps | None:
        path = self._path(blob_path)
        if not path.exists():
            return None
        tags = json.loads(path.with_suffix(".tags.json").read_text())
        return BlobProps(etag=tags["etag"], size=path.stat().st_size, sha256="")

    def get_scan_tag(self, blob_path: str) -> str | None:
        """Index tag written by Defender. None = no verdict yet."""
        sidecar = self._path(blob_path).with_suffix(".tags.json")
        if not sidecar.exists():
            return None
        tags = json.loads(sidecar.read_text())
        if tags["verdict"] is None or time.time() < tags["ready_at"]:
            return None
        return tags["verdict"]

    def open_if_etag(self, blob_path: str, etag: str) -> Iterator[bytes] | None:
        """Conditional read: returns None when content no longer matches the registered ETag."""
        props = self.get_properties(blob_path)
        if props is None or props.etag != etag:
            return None

        def gen() -> Iterator[bytes]:
            with open(self._path(blob_path), "rb") as f:
                while chunk := f.read(CHUNK):
                    yield chunk

        return gen()

    def delete(self, blob_path: str) -> None:
        path = self._path(blob_path)
        path.unlink(missing_ok=True)
        path.with_suffix(".tags.json").unlink(missing_ok=True)


store = MockBlobStore()
