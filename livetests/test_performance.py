"""Speed and load against a live deployment (story 19). Thresholds are the ones in the backlog."""

import os
import statistics
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest

from .conftest import SCAN_WAIT, Api

load = pytest.mark.skipif(not os.getenv("LIVE_LOAD"), reason="LIVE_LOAD not set")


def p95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))]


def test_status_answers_in_under_half_a_second_p95(api: Api, clean_file: dict[str, Any]) -> None:
    times = []
    for _ in range(40):
        t = time.perf_counter()
        assert api.status(api.ana, clean_file["id"]).status_code == 200
        times.append(time.perf_counter() - t)
    assert p95(times) < 0.5, f"p95 {p95(times):.3f}s median {statistics.median(times):.3f}s"


def test_download_starts_in_under_one_second(api: Api, clean_file: dict[str, Any]) -> None:
    started = time.perf_counter()
    with api.http.stream("GET", f"/api/v1/files/{clean_file['id']}/download", headers=api.ana) as r:
        first = next(r.iter_bytes(1), b"")
        elapsed = time.perf_counter() - started
        assert r.status_code == 200 and first
    assert elapsed < 1.0, f"first byte after {elapsed:.2f}s"


def test_the_first_clean_file_reached_its_verdict_within_the_promised_wait(clean_file: dict[str, Any]) -> None:
    assert clean_file["final"]["state"] == "CLEAN"
    assert clean_file["seconds"] <= SCAN_WAIT, f"took {clean_file['seconds']:.0f}s of {SCAN_WAIT:.0f}s allowed"


@load
def test_three_big_uploads_at_the_same_time_all_finish(api: Api) -> None:
    sizes = [49, 49, 49]  # MB. 50 is the "general" limit; 100 MB videos are covered by the next test
    blobs = [
        os.urandom(1024 * 1024) * s for s in sizes
    ]  # repeated 1 MB chunk: fast to make, still not compressible per chunk

    def go(i: int) -> tuple[int, float]:
        t = time.time()
        r = api.upload(api.ana, f"big-{i}.pdf", b"%PDF-1.4\n" + blobs[i])
        return r.status_code, time.time() - t

    with ThreadPoolExecutor(3) as pool:
        out = list(pool.map(go, range(3)))
    assert all(code == 202 for code, _ in out), out
    assert max(sec for _, sec in out) < 180, out


@load
def test_a_100_mb_video_is_accepted_for_the_courses_module(api: Api) -> None:
    r = api.upload(
        api.ana,
        "video.mp4",
        b"\x00\x00\x00\x18ftypmp42" + os.urandom(1024) * (99 * 1024),
        purpose="onboarding_video",
        module="cursos",
    )
    assert r.status_code == 202, r.text


@load
def test_verify_with_100_files_is_fast_and_exact(api: Api) -> None:
    ids: list[str] = []
    with ThreadPoolExecutor(8) as pool:
        ids = list(
            pool.map(
                lambda i: api.upload(api.ana, f"v{i}.txt", f"file {i} {os.urandom(8).hex()}".encode()).json()[
                    "file_id"
                ],
                range(100),
            )
        )
    for fid in ids:
        assert api.wait_for(api.ana, fid, {"CLEAN"})["state"] == "CLEAN"
    times = []
    for _ in range(10):
        t = time.perf_counter()
        r = api.verify(api.ana, ids)
        times.append(time.perf_counter() - t)
        assert r.status_code == 200 and r.json()["all_usable"] is True and len(r.json()["files"]) == 100
    assert p95(times) < 3.0, f"verify 100 p95 {p95(times):.2f}s"
