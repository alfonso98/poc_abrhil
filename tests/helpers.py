import io
import time
import uuid
import zipfile
from typing import Any

from fastapi.testclient import TestClient

BASE = "/api/v1/files"
ANA = {"Authorization": "Bearer token-ana", "x-tenant-id": "acme"}
BETO = {"Authorization": "Bearer token-beto", "x-tenant-id": "acme"}
DANI = {"Authorization": "Bearer token-dani", "x-tenant-id": "acme"}
CARLA = {"Authorization": "Bearer token-carla", "x-tenant-id": "globex"}
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def upload(
    c: TestClient,
    headers: dict[str, str],
    name: str,
    data: bytes,
    key: str | None = None,
    purpose: str = "general",
    module: str | None = "presupuestos",
) -> Any:
    return c.post(
        BASE,
        headers={**headers, "Idempotency-Key": key or str(uuid.uuid4())},
        files={"file": (name, data)},
        data={"purpose": purpose, **({"module": module} if module else {})},
    )


def status(c: TestClient, headers: dict[str, str], file_id: str) -> dict[str, Any]:
    body: dict[str, Any] = c.get(f"{BASE}/{file_id}/status", headers=headers).json()
    return body


def wait_for_state(
    c: TestClient, headers: dict[str, str], file_id: str, state: str, timeout: float = 6.0
) -> dict[str, Any]:
    """Poll the status endpoint (which syncs the scan result) until the file reaches `state`."""
    deadline = time.time() + timeout
    while True:
        s = status(c, headers, file_id)
        if s["state"] == state or time.time() > deadline:
            return s
        time.sleep(0.1)


def encrypted_zip() -> bytes:
    """A zip whose headers carry the 'encrypted' flag, as a password-protected zip does."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "x")
    raw = bytearray(buf.getvalue())
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        raw[raw.find(sig) + off] |= 1
    return bytes(raw)
