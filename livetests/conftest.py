"""Live tests (story 19): they talk to a RUNNING deployment over HTTP. Nothing here starts the app.

Needed in the environment (never on the command line, never pasted into chats):
  LIVE_BASE_URL          e.g. http://abrhil-files-4fd939b1.eastus.cloudapp.azure.com   (no trailing slash)
  IDENTITY_JWT_SECRET    the same secret the deployment uses; tokens are signed here and printed nowhere
Optional switches (each one is a bigger or riskier part; all off by default):
  LIVE_LOAD=1            load tests (3 concurrent big uploads, 100 files verified together)
  LIVE_AZ=1 + LIVE_STORAGE_ACCOUNT=<name>   tests that change blobs/tags with the az CLI (needs a privileged login)
  LIVE_DRILLS=1          failure drills with kubectl (restarts the API pod)
  LIVE_SCAN_WAIT=900     the deployment's SCAN_WAIT_SECONDS (default 900)
Run: uv run pytest livetests -v   (a report is written to livetests/report.md)
"""

import os
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.adapters.jwt_identity import issue_token

BASE = os.getenv("LIVE_BASE_URL", "").rstrip("/")
SECRET = os.getenv("IDENTITY_JWT_SECRET", "")
SCAN_WAIT = float(os.getenv("LIVE_SCAN_WAIT", "900"))
REPORT = Path(__file__).parent / "report.md"
_results: list[tuple[str, str, float]] = []

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if BASE and SECRET:
        return
    skip = pytest.mark.skip(reason="set LIVE_BASE_URL and IDENTITY_JWT_SECRET to run the live tests")
    for item in items:
        item.add_marker(skip)


def pytest_runtest_logreport(report: pytest.TestReport) -> None:
    if report.when == "call" or (report.when == "setup" and report.outcome == "skipped"):
        _results.append((report.nodeid.split("::", 1)[-1], report.outcome, report.duration))


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if not _results or not (BASE and SECRET):
        return
    lines = [
        f"# Live test report, {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}",
        f"\nTarget: `{BASE}`. Scan wait assumed: {SCAN_WAIT:.0f} s.\n",
        "| Test | Result | Seconds |",
        "|---|---|---|",
    ]
    lines += [f"| `{n}` | {o} | {d:.1f} |" for n, o, d in _results]
    passed = sum(o == "passed" for _, o, _ in _results)
    lines.append(
        f"\n{passed} passed, {sum(o == 'failed' for _, o, _ in _results)} failed, "
        f"{sum(o == 'skipped' for _, o, _ in _results)} skipped (switches off)."
    )
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")


def headers(user: str, role: str, tenant: str, tenants: tuple[str, ...] | None = None) -> dict[str, str]:
    token = issue_token(SECRET or "x" * 32, user, role, tenants or (tenant,), ttl_seconds=3600)
    return {"Authorization": f"Bearer {token}", "x-tenant-id": tenant}


class Api:
    """Thin client; every call has a timeout so a hung service fails the test instead of hanging the run."""

    def __init__(self) -> None:
        self.http = httpx.Client(base_url=BASE, timeout=httpx.Timeout(120.0, connect=15.0))
        self.ana = headers("live-ana", "user", "live-acme")
        self.admin = headers("live-admin", "admin", "live-acme")
        self.other = headers("live-carla", "user", "live-globex")

    def upload(
        self,
        who: dict[str, str],
        name: str,
        data: bytes,
        key: str | None = None,
        purpose: str = "general",
        module: str = "presupuestos",
    ) -> httpx.Response:
        import uuid

        return self.http.post(
            "/api/v1/files",
            headers={**who, "Idempotency-Key": key or str(uuid.uuid4())},
            files={"file": (name, data)},
            data={"purpose": purpose, "module": module},
        )

    def status(self, who: dict[str, str], file_id: str) -> httpx.Response:
        return self.http.get(f"/api/v1/files/{file_id}/status", headers=who)

    def download(self, who: dict[str, str], file_id: str) -> httpx.Response:
        return self.http.get(f"/api/v1/files/{file_id}/download", headers=who)

    def verify(self, who: dict[str, str], ids: list[str]) -> httpx.Response:
        return self.http.post("/api/v1/files/verify", headers=who, json={"file_ids": ids})

    def wait_for(
        self, who: dict[str, str], file_id: str, states: set[str], timeout: float | None = None
    ) -> dict[str, Any]:
        """Poll with backoff until the file is in one of `states`, or time runs out (then the last answer)."""
        end = time.time() + (timeout if timeout is not None else SCAN_WAIT + 300)
        delay = 2.0
        body: dict[str, Any] = {}
        while time.time() < end:
            body = self.status(who, file_id).json()
            if body.get("state") in states:
                return body
            time.sleep(delay)
            delay = min(delay * 1.5, 15.0)
        return body


@pytest.fixture(scope="session")
def api() -> Iterator[Api]:
    client = Api()
    yield client
    client.http.close()


@pytest.fixture(scope="session")
def clean_file(api: Api) -> dict[str, Any]:
    """One clean file shared by the tests that only need an existing usable file. Records the time it took."""
    data = b"live clean file " + os.urandom(16).hex().encode()
    started = time.time()
    r = api.upload(api.ana, "live-clean.txt", data)
    assert r.status_code == 202, r.text
    fid = r.json()["file_id"]
    final = api.wait_for(api.ana, fid, {"CLEAN", "MALICIOUS", "REJECTED", "SCAN_REVIEW_REQUIRED"})
    return {"id": fid, "data": data, "final": final, "seconds": time.time() - started}
