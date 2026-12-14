"""Failure drills (story 19). They change the running system, so they need LIVE_DRILLS=1 and kubectl access."""

import os
import subprocess
import threading
import time
import uuid

import pytest

from .conftest import Api

drills = pytest.mark.skipif(not os.getenv("LIVE_DRILLS"), reason="LIVE_DRILLS not set")


@drills
def test_restarting_the_api_during_an_upload_loses_nothing_and_the_retry_is_safe(api: Api) -> None:
    key = str(uuid.uuid4())
    data = os.urandom(1024 * 1024) * 40
    first: list[int] = []

    def slow_upload() -> None:
        try:
            first.append(api.upload(api.ana, "restart.pdf", b"%PDF-1.4\n" + data, key=key).status_code)
        except Exception:
            first.append(-1)  # the connection was cut: exactly what the drill causes

    t = threading.Thread(target=slow_upload)
    t.start()
    time.sleep(0.5)
    subprocess.run(
        ["kubectl", "-n", "file-service", "rollout", "restart", "deployment/file-service-api"], check=True, timeout=60
    )
    t.join(timeout=180)
    subprocess.run(
        ["kubectl", "-n", "file-service", "rollout", "status", "deployment/file-service-api", "--timeout=240s"],
        check=True,
        timeout=300,
    )
    for _ in range(10):  # the new pod needs a moment to take traffic
        retry = api.upload(api.ana, "restart.pdf", b"%PDF-1.4\n" + data, key=key)
        if retry.status_code in (200, 202):
            break
        time.sleep(5)
    assert retry.status_code in (200, 202), retry.text
    final = api.wait_for(api.ana, retry.json()["file_id"], {"CLEAN", "UPLOAD_FAILED", "REJECTED"})
    assert final["state"] in (
        "CLEAN",
        "UPLOAD_FAILED",
    )  # a clear outcome, never a file that looks fine but is half-written
    if final["state"] == "CLEAN":
        assert api.download(api.ana, retry.json()["file_id"]).content == b"%PDF-1.4\n" + data


@drills
def test_the_reconcile_job_can_be_started_by_hand_and_finishes(api: Api) -> None:
    name = f"live-{int(time.time())}"
    subprocess.run(
        ["kubectl", "-n", "file-service", "create", "job", "--from=cronjob/file-service-reconcile", name],
        check=True,
        timeout=60,
    )
    done = subprocess.run(
        ["kubectl", "-n", "file-service", "wait", "--for=condition=complete", f"job/{name}", "--timeout=280s"],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    subprocess.run(["kubectl", "-n", "file-service", "delete", "job", name], timeout=60)
