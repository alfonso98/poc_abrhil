"""Scan log cross-check (story 10): a clean tag is not enough, the Defender log must agree for the same blob version."""

from datetime import datetime, timedelta

import pytest
from sqlalchemy import select

from app import config
from app.adapters.azure_log import AzureScanLog
from app.db import SessionLocal
from app.domain.errors import StartupError
from app.domain.models import AuditLog, FileState
from app.domain.scan import ScanLogEntry, ScanResult, Verdict, normalize_etag, parse_log_row, parse_scan_tags
from app.wiring import build_ports

from .test_scan import OBSERVED, T0, Script, make, sync, verdict

pytestmark = pytest.mark.usefixtures("database")

# Rows copied from the real log (Dec 2026 spike)
REAL_ENCRYPTED = (
    "Error",
    '{"errorMessage":"SAM259210: Scan failed - blob is protected by password."}',
    "0x8DF545FF8134CE3",
)
REAL_CLEAN = ("No threats found", None, "0x8DF595C25C2E00A")
REAL_MALICIOUS = ("Malicious", None, "0x8DF595C1B2562C7")
WHEN = datetime(2026, 12, 13, 21, 0, 25)


def entry(kind: str, etag: str = "e1") -> ScanLogEntry:
    return ScanLogEntry(ScanResult(kind_of(kind), None, T0), normalize_etag(etag))


def kind_of(name: str) -> Verdict:
    return Verdict(name)


def with_log(*rows: ScanLogEntry) -> Script:
    s = Script()
    s.log_on = True
    s.log = list(rows)
    return s


# ------------------------------------------------------------------------------------------------ parsing real rows
def test_real_log_rows_are_understood() -> None:
    enc = parse_log_row(*REAL_ENCRYPTED, WHEN)
    assert enc.result.verdict == Verdict.ENCRYPTED_ARCHIVE and enc.result.code == "SAM259210"
    assert parse_log_row(*REAL_CLEAN, WHEN).result.verdict == Verdict.CLEAN
    assert parse_log_row(*REAL_MALICIOUS, WHEN).result.verdict == Verdict.MALICIOUS


def test_unknown_log_values_are_never_clean() -> None:
    assert parse_log_row("Mostly fine", None, "0x1", WHEN).result.verdict == Verdict.UNKNOWN
    assert (
        parse_log_row("Error", '{"errorMessage":"SAM100001: too big"}', "0x1", WHEN).result.verdict
        == Verdict.NOT_SCANNED
    )
    assert parse_log_row("Error", None, "0x1", WHEN).result.verdict == Verdict.UNKNOWN


def test_etags_compare_without_quotes_or_case() -> None:
    assert normalize_etag('"0x8DF5960C34F7187"') == normalize_etag("0x8df5960c34f7187")


# ------------------------------------------------------------------------------------------------ the rule
def test_clean_tag_and_clean_log_for_the_same_version_is_clean() -> None:
    s = with_log(entry("CLEAN"))
    s.verdict = verdict("clean")
    assert sync(make(), s).state == "CLEAN"


def test_clean_tag_without_a_log_row_waits() -> None:
    s = with_log()
    s.verdict = verdict("clean")
    assert sync(make(), s).state == "PENDING_SCAN"


def test_clean_tag_without_a_log_row_needs_review_when_the_wait_is_over() -> None:
    s = with_log()
    s.verdict = verdict("clean")
    f = sync(make(deadline_in=-1), s)
    assert (f.state, f.state_reason) == ("SCAN_REVIEW_REQUIRED", "SCAN_LOG_MISSING")
    assert s.deleted == []


def test_a_late_log_row_resolves_the_review() -> None:
    s = with_log()
    s.verdict = verdict("clean")
    f = sync(make(deadline_in=-1), s)
    assert f.state == "SCAN_REVIEW_REQUIRED"
    s.log = [entry("CLEAN")]
    assert sync(f, s).state == "CLEAN"


def test_a_log_row_for_another_version_of_the_blob_does_not_count() -> None:
    """The overwrite case: the log has a clean row, but for the old content (another ETag)."""
    s = with_log(entry("CLEAN", etag="old-version"))
    s.verdict = verdict("clean")
    assert sync(make(), s).state == "PENDING_SCAN"


def test_forged_clean_tag_on_malware_is_caught_by_the_log() -> None:
    """The Dec 2026 spike: tag-write lets someone relabel a malicious blob as clean. The log still says malicious."""
    s = with_log(entry("MALICIOUS"))
    s.verdict = verdict("clean")  # the forged tag
    rec = make()
    f = sync(rec, s)
    assert (f.state, f.deletion_state) == ("MALICIOUS", "DONE") and s.deleted == [rec.blob_path]
    assert _incidents(f.id) == ["SCAN_SOURCES_DISAGREE: tag clean, log malicious"]


def test_clean_tag_with_an_unscannable_log_row_needs_review() -> None:
    s = with_log(entry("ENCRYPTED_ARCHIVE"))
    s.verdict = verdict("clean")
    f = sync(make(), s)
    assert (f.state, f.state_reason) == ("SCAN_REVIEW_REQUIRED", "SCAN_SOURCES_DISAGREE")
    assert s.deleted == []


def test_contradicting_log_rows_are_not_clean() -> None:
    s = with_log(entry("CLEAN"), entry("UNKNOWN"))
    s.verdict = verdict("clean")
    assert sync(make(), s).state == "SCAN_REVIEW_REQUIRED"


def test_forged_malicious_tag_still_blocks_and_is_reported() -> None:
    """Blocking is the safe direction, so the tag is honoured; the disagreement is recorded."""
    s = with_log(entry("CLEAN"))
    s.verdict = verdict("malicious")
    f = sync(make(), s)
    assert f.state == "MALICIOUS"
    assert _incidents(f.id) == ["SCAN_SOURCES_DISAGREE: tag malicious, log clean"]


def test_a_deleted_tag_cannot_hide_malware() -> None:
    s = with_log(entry("MALICIOUS"))  # no tag at all
    f = sync(make(), s)
    assert f.state == "MALICIOUS"
    assert _incidents(f.id) == ["SCAN_SOURCES_DISAGREE: no usable tag, log malicious"]


def test_a_stale_clean_tag_with_a_malicious_log_for_the_current_version_is_malicious() -> None:
    s = Script(modified=T0 + timedelta(minutes=5))  # blob rewritten after the (old) tag
    s.log_on = True
    s.log = [entry("MALICIOUS")]
    s.verdict = verdict("clean")
    assert sync(make(), s).state == "MALICIOUS"


def test_log_alone_never_makes_a_file_clean() -> None:
    s = with_log(entry("CLEAN"))  # no tag
    assert sync(make(), s).state == "PENDING_SCAN"
    assert sync(make(deadline_in=-1), s).state == "SCAN_REVIEW_REQUIRED"


def test_password_protected_tag_does_not_wait_for_the_log() -> None:
    s = with_log()
    s.verdict = verdict("password")
    assert sync(make(), s).state == "REJECTED"


@pytest.mark.parametrize("state", [FileState.PENDING_SCAN, FileState.SCAN_REVIEW_REQUIRED])
def test_an_unreadable_log_changes_nothing_and_never_decides_on_the_tag_alone(state: FileState) -> None:
    s = with_log(entry("CLEAN"))
    s.log_down = True
    s.verdict = verdict("clean")
    f = sync(make(state, deadline_in=-1), s)
    assert f.state == state.value and f.state_reason is None
    s.log_down = False
    assert sync(f, s).state == "CLEAN"  # recovers on the next poll


def test_an_unreadable_log_does_not_stop_a_malicious_tag() -> None:
    s = with_log()
    s.log_down = True
    s.verdict = verdict("malicious")
    assert sync(make(), s).state == "MALICIOUS"


def test_with_the_check_off_the_tag_alone_decides() -> None:
    s = Script()  # log_on False: local and demo runs
    s.verdict = verdict("clean")
    assert sync(make(), s).state == "CLEAN"


def _incidents(file_id: str) -> list[str]:
    with SessionLocal() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.file_id == file_id, AuditLog.action == "INCIDENT")).all()
        return [r.detail or "" for r in rows]


# ------------------------------------------------------------------------------------------------ the Azure reader
class FakeResponse:
    def __init__(self, rows: list[list[object]], status: str = "Success") -> None:
        from azure.monitor.query import LogsQueryStatus

        self.status = LogsQueryStatus.SUCCESS if status == "Success" else LogsQueryStatus.PARTIAL
        self.tables = [type("T", (), {"rows": rows})()]


class FakeClient:
    def __init__(self, response: object = None, error: Exception | None = None) -> None:
        self.response, self.error = response, error
        self.queries: list[tuple[str, str]] = []

    def query_workspace(self, workspace_id: str, query: str, timespan: object) -> object:
        self.queries.append((workspace_id, query))
        if self.error:
            raise self.error
        return self.response


PATH = "acme/0b1c2d3e-0000-4000-8000-000000000001"
BASE = "https://abrhilspike.blob.core.windows.net/quarantine"


def reader(client: FakeClient) -> AzureScanLog:
    return AzureScanLog(client, "00000000-0000-0000-0000-000000000000", BASE, 14)  # type: ignore[arg-type]


def test_the_query_names_the_blob_and_the_exact_version() -> None:
    c = FakeClient(FakeResponse([["No threats found", "", "0x8DF595C25C2E00A", WHEN]]))
    out = reader(c).find_scans(PATH, '"0x8DF595C25C2E00A"')
    assert [e.result.verdict for e in out] == [Verdict.CLEAN] and out[0].etag == "0x8df595c25c2e00a"
    query = c.queries[0][1]
    assert f"'{BASE}/{PATH}'" in query and "'0x8df595c25c2e00a'" in query


def test_values_that_do_not_look_like_ours_never_reach_the_query() -> None:
    c = FakeClient(FakeResponse([]))
    for bad_path, bad_etag in [
        ("acme/x' | take 1 //", "0x1"),
        ("../etc/passwd", "0x1"),
        (PATH, "0x1' or 1==1 //"),
        (PATH, ""),
    ]:
        with pytest.raises(ValueError):
            reader(c).find_scans(bad_path, bad_etag)
    assert c.queries == []


def test_query_failures_and_partial_answers_are_log_errors() -> None:
    from azure.core.exceptions import HttpResponseError

    from app.domain.ports import ScanLogError

    with pytest.raises(ScanLogError):
        reader(FakeClient(error=HttpResponseError("boom"))).find_scans(PATH, "0x1")
    with pytest.raises(ScanLogError):
        reader(FakeClient(FakeResponse([], status="Partial"))).find_scans(PATH, "0x1")


# ------------------------------------------------------------------------------------------------ wiring
def test_production_refuses_to_run_without_the_cross_check(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "SCAN_CROSS_CHECK", "off")
    monkeypatch.setattr(config, "IDENTITY_JWT_SECRET", "x" * 40)  # a production-grade secret, so only the check is left
    with pytest.raises(StartupError, match="SCAN_CROSS_CHECK"):
        build_ports("production", "jwt", "azure", "azure")


def test_the_azure_log_needs_a_workspace_id(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config, "SCAN_LOG_WORKSPACE_ID", "not-a-guid")
    monkeypatch.setattr(config, "AZURE_STORAGE_ACCOUNT_URL", "https://x.blob.core.windows.net")
    monkeypatch.setattr(config, "AZURE_AUTH", "default")
    with pytest.raises(StartupError, match="SCAN_LOG_WORKSPACE_ID"):
        AzureScanLog.from_settings()


def test_the_demo_stack_runs_with_the_fake_log() -> None:
    ports = build_ports("test", "jwt", "fake", "fake")
    assert ports.scan_log is not None


def test_observed_tag_values_still_parse() -> None:  # keeps the shared fixtures in use and checked
    assert parse_scan_tags(OBSERVED["clean"]) is not None
