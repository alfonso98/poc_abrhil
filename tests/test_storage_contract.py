"""One contract for every BlobStore (story 07): the fake store, the Azurite emulator, and a real storage account.

The fake always runs. Azurite runs when it answers on localhost:10000 (CI starts it; locally: `npx azurite-blob
--skipApiVersionCheck`). A real account runs only when AZURE_TEST_ACCOUNT_URL is set (you sign in with `az login`);
it is never reached otherwise. Set REQUIRE_AZURITE=1 to fail instead of skip when the emulator is missing.
"""

import hashlib
import io
import os
import socket
import tracemalloc
import uuid
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from azure.storage.blob import BlobServiceClient

from app.adapters.azure_blob import AzureBlobStore, AzureScanReader
from app.adapters.fakes.storage import FakeBlobStore
from app.domain.ports import BlobStore, LimitExceeded, StorageError

EMULATOR_URL = "http://127.0.0.1:10000/devstoreaccount1"
EMULATOR_CRED = {
    "account_name": "devstoreaccount1",
    "account_key": "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==",
}
MB = 1024 * 1024


@dataclass
class Backend:
    name: str
    store: BlobStore
    tamper: Callable[[str, bytes], None]  # change a blob's content behind the service's back
    privileged: BlobServiceClient | None = None  # emulates Defender writing tags (azure backends only)
    container: str = ""


def _emulator_up() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", 10000), timeout=0.5):
            return True
    except OSError:
        return False


def _path() -> str:
    return f"acme/{uuid.uuid4()}"


@pytest.fixture
def fake_backend(tmp_path: Path) -> Backend:
    store = FakeBlobStore(root=tmp_path / "blobs", scan_delay_seconds=0)

    def tamper(path: str, data: bytes) -> None:
        (store.root / path).write_bytes(data)
        sidecar = store._sidecar(path)
        sidecar.write_text(sidecar.read_text().replace(store.get_properties(path).etag, "changed" * 4))  # type: ignore[union-attr]

    return Backend("fake", store, tamper)


def _azure_backend(name: str, url: str, credential: Any) -> Iterator[Backend]:
    container = f"t{uuid.uuid4().hex[:16]}"
    service = BlobServiceClient(url, credential=credential)
    service.create_container(container)
    store = AzureBlobStore.connect(url, container, credential)

    def tamper(path: str, data: bytes) -> None:
        service.get_container_client(container).upload_blob(path, data, overwrite=True)

    try:
        yield Backend(name, store, tamper, service, container)
    finally:
        service.delete_container(container)


@pytest.fixture
def azurite_backend() -> Iterator[Backend]:
    if not _emulator_up():
        if os.getenv("REQUIRE_AZURITE"):
            pytest.fail("Azurite is required (REQUIRE_AZURITE=1) but nothing answers on 127.0.0.1:10000")
        pytest.skip("Azurite is not running")
    yield from _azure_backend("azurite", EMULATOR_URL, EMULATOR_CRED)


@pytest.fixture
def real_backend() -> Iterator[Backend]:
    url = os.getenv("AZURE_TEST_ACCOUNT_URL")
    if not url:
        pytest.skip("AZURE_TEST_ACCOUNT_URL is not set (real account contract run)")
    from azure.identity import DefaultAzureCredential

    yield from _azure_backend("azure", url, DefaultAzureCredential())


@pytest.fixture(params=["fake", "azurite", "azure"])
def backend(request: pytest.FixtureRequest) -> Backend:
    b: Backend = request.getfixturevalue(f"{request.param}_backend" if request.param != "azure" else "real_backend")
    return b


def _write(b: Backend, data: bytes, path: str | None = None, limit: int = 50 * MB) -> tuple[str, Any]:
    p = path or _path()
    return p, b.store.write_stream(p, io.BytesIO(data), limit, "file.bin")


def test_write_reports_size_hash_and_the_etag_the_store_will_report(backend: Backend) -> None:
    data = os.urandom(300_000)
    path, props = _write(backend, data)
    assert props.size == len(data)
    assert props.sha256 == hashlib.sha256(data).hexdigest()
    stored = backend.store.get_properties(path)
    assert stored is not None and stored.etag == props.etag and stored.size == len(data)


def test_a_blob_is_never_overwritten(backend: Backend) -> None:
    path, _ = _write(backend, b"first")
    with pytest.raises(FileExistsError):
        _write(backend, b"second", path)
    stream = backend.store.open_if_etag(path, backend.store.get_properties(path).etag)  # type: ignore[union-attr]
    assert stream is not None and b"".join(stream) == b"first"


def test_size_limit_is_exact_and_leaves_nothing_behind(backend: Backend) -> None:
    ok_path, ok = _write(backend, b"x" * 1000, limit=1000)
    assert ok.size == 1000
    over = _path()
    with pytest.raises(LimitExceeded):
        backend.store.write_stream(over, io.BytesIO(b"x" * 1001), 1000, "f.bin")
    assert backend.store.get_properties(over) is None
    assert backend.store.get_properties(ok_path) is not None


def test_a_big_upload_over_the_limit_stops_early(backend: Backend) -> None:
    over = _path()
    with pytest.raises(LimitExceeded):
        backend.store.write_stream(over, io.BytesIO(b"x" * (9 * MB)), 5 * MB, "f.bin")  # several blocks in
    assert backend.store.get_properties(over) is None


def test_download_only_when_the_etag_still_matches(backend: Backend) -> None:
    path, props = _write(backend, b"original")
    stream = backend.store.open_if_etag(path, props.etag)
    assert stream is not None and b"".join(stream) == b"original"
    assert backend.store.open_if_etag(path, '"0xDEADBEEF"') is None
    assert backend.store.open_if_etag(f"acme/{uuid.uuid4()}", props.etag) is None  # missing blob


def test_changed_content_is_not_served(backend: Backend) -> None:
    path, props = _write(backend, b"original")
    backend.tamper(path, b"swapped!")
    assert backend.store.open_if_etag(path, props.etag) is None
    changed = backend.store.get_properties(path)
    assert changed is not None and changed.etag != props.etag


def test_delete_is_idempotent(backend: Backend) -> None:
    path, _ = _write(backend, b"bye")
    backend.store.delete(path)
    backend.store.delete(path)
    assert backend.store.get_properties(path) is None


def test_open_binary_is_seekable_and_zip_files_can_be_read(backend: Backend) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "hello " * 2000)
        z.writestr("b.txt", "world")
    path, _ = _write(backend, buf.getvalue())
    with backend.store.open_binary(path) as f:
        assert zipfile.ZipFile(f).namelist() == ["a.txt", "b.txt"]
        f.seek(0)
        assert f.read(2) == b"PK"
        f.seek(-22, io.SEEK_END)
        assert f.read(4) == b"PK\x05\x06"
    with pytest.raises(FileNotFoundError):
        backend.store.open_binary(f"acme/{uuid.uuid4()}")


class _Zeros:
    """100 MB of data that never exists in memory all at once."""

    def __init__(self, total: int) -> None:
        self.left = total

    def read(self, size: int = -1) -> bytes:
        n = self.left if size < 0 else min(size, self.left)
        self.left -= n
        return b"\0" * n


def test_a_100_mb_upload_keeps_memory_flat(backend: Backend) -> None:
    tracemalloc.start()
    try:
        props = backend.store.write_stream(_path(), _Zeros(100 * MB), 100 * MB, "big.mp4")  # type: ignore[arg-type]
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert props.size == 100 * MB
    assert peak < 48 * MB, f"peak Python memory was {peak / MB:.0f} MB for a 100 MB upload"


# ---------------------------------------------------------------- Azure only
def test_paths_that_are_not_tenant_slash_file_id_are_refused(azurite_backend: Backend) -> None:
    for bad in ("../x", "acme/../etc", "x", "acme/not-a-uuid", "/acme/" + str(uuid.uuid4()), "../" + str(uuid.uuid4())):
        with pytest.raises(ValueError):
            azurite_backend.store.get_properties(bad)


def test_the_scan_verdict_is_read_from_the_index_tag(azurite_backend: Backend) -> None:
    b = azurite_backend
    path, _ = _write(b, b"scan me")
    reader = AzureScanReader(b.store)  # type: ignore[arg-type]
    assert reader.get_scan_tag(path) is None  # no verdict yet
    assert b.privileged is not None
    # What Defender does after scanning (the test plays Defender with a privileged client)
    blob = b.privileged.get_blob_client(b.container, path)
    blob.set_blob_tags(
        {"Malware Scanning scan result": "No threats found", "Malware Scanning scan time UTC": "2026-12-06 23:56:29Z"}
    )
    assert reader.get_scan_tag(path) == "No threats found"
    assert reader.get_scan_tag(f"acme/{uuid.uuid4()}") is None  # missing blob


def test_setting_tags_does_not_change_the_etag(azurite_backend: Backend) -> None:
    """The scan result arrives as a tag write. If that changed the ETag every file would look tampered with."""
    b = azurite_backend
    path, props = _write(b, b"tagged")
    assert b.privileged is not None
    b.privileged.get_blob_client(b.container, path).set_blob_tags({"Malware Scanning scan result": "No threats found"})
    after = b.store.get_properties(path)
    assert after is not None and after.etag == props.etag


def test_an_outage_is_a_storage_error_not_a_missing_blob() -> None:
    dead = AzureBlobStore.connect(
        "http://127.0.0.1:1/devstoreaccount1", "quarantine", EMULATOR_CRED, retry_total=0, connection_timeout=1
    )
    path = _path()
    with pytest.raises(StorageError):
        dead.get_properties(path)
    with pytest.raises(StorageError):
        dead.write_stream(path, io.BytesIO(b"x"), 10, "f.bin")
    with pytest.raises(StorageError):
        dead.delete(path)
