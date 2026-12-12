import io
import time
import uuid
import zipfile
from typing import Any

from fastapi.testclient import TestClient

from app.adapters.jwt_identity import issue_token

BASE = "/api/v1/files"
SECRET = "dev-tests-only-secret-0123456789abcdef"  # same value conftest puts in IDENTITY_JWT_SECRET


def headers_for(
    user: str, role: str, tenants: tuple[str, ...], tenant: str | None = None, ttl: int = 3600
) -> dict[str, str]:
    """Headers for a caller with a freshly signed token. `tenant` is the one the request acts on."""
    token = issue_token(SECRET, user, role, tenants, ttl_seconds=ttl)
    return {"Authorization": f"Bearer {token}", "x-tenant-id": tenant or tenants[0]}


ANA = headers_for("ana", "user", ("acme",))  # owner of most test files
BETO = headers_for("beto", "approver", ("acme",))  # approver: sees only what a grant allows (story 11)
DANI = headers_for("dani", "admin", ("acme",))  # admin of acme
CARLA = headers_for("carla", "user", ("globex",))  # another company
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
