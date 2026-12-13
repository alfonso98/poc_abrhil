"""What the scanner said about a file, in the service's own words (story 10).

Defender for Storage writes two blob index tags. This module turns them into one value the state machine understands,
so nothing outside the Azure adapter ever sees tag names or message texts. Values observed in the real spike:

    Malware Scanning scan result   "No threats found" | "Malicious" | "SAM259210: Scan failed - ... password."
    Malware Scanning scan time UTC "2026-12-06 23:56:29Z"
"""

import enum
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

RESULT_TAG = "Malware Scanning scan result"
TIME_TAG = "Malware Scanning scan time UTC"

ENCRYPTED_CODE = "SAM259210"  # "blob is protected by password"
_CODE = re.compile(r"^(SAM\d+)\s*:")


class Verdict(enum.StrEnum):
    CLEAN = "CLEAN"
    MALICIOUS = "MALICIOUS"
    ENCRYPTED_ARCHIVE = "ENCRYPTED_ARCHIVE"
    NOT_SCANNED = "NOT_SCANNED"  # the scanner could not scan it (code says why); not clean, not proven malicious
    UNKNOWN = "UNKNOWN"  # a value we have never seen: never treated as clean


@dataclass(frozen=True)
class ScanResult:
    verdict: Verdict
    code: str | None = None  # SAM code for NOT_SCANNED
    scanned_at: datetime | None = None

    @property
    def label(self) -> str:
        """Short text stored on the file row (column is 64 characters)."""
        return f"{self.verdict.value}({self.code})" if self.code else self.verdict.value


def parse_scan_time(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.strptime(raw.strip(), "%Y-%m-%d %H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def parse_scan_tags(tags: Mapping[str, str]) -> ScanResult | None:
    """None means the scanner has not written a verdict yet."""
    raw = tags.get(RESULT_TAG)
    if raw is None:
        return None
    when = parse_scan_time(tags.get(TIME_TAG))
    text = raw.strip()
    if text == "No threats found":
        return ScanResult(Verdict.CLEAN, scanned_at=when)
    if text == "Malicious":
        return ScanResult(Verdict.MALICIOUS, scanned_at=when)
    m = _CODE.match(text)
    if m is None:
        return ScanResult(Verdict.UNKNOWN, scanned_at=when)
    if m.group(1) == ENCRYPTED_CODE:
        return ScanResult(Verdict.ENCRYPTED_ARCHIVE, m.group(1), when)
    return ScanResult(Verdict.NOT_SCANNED, m.group(1), when)


def is_stale(result: ScanResult, blob_last_modified: datetime | None) -> bool:
    """A verdict older than the content it sits on belongs to a previous version of the blob (overwrite case).

    A verdict with no readable time cannot be shown to be fresh, so it is stale too. If the storage gives no
    last-modified time there is nothing to compare with and the verdict is accepted.
    """
    if blob_last_modified is None:
        return False
    if result.scanned_at is None:
        return True
    # tag times have one-second resolution: compare at that resolution
    return result.scanned_at < blob_last_modified.replace(microsecond=0)


# ------------------------------------------------------------------------------------------------ the scan log
# Second evidence source (decision after the Dec 2026 spike). Defender also writes every scan to a Log Analytics table
# (StorageMalwareScanningResults). Unlike the tags, nobody holding tag-write can change it, and each row names the exact
# blob version it scanned (BlobEtag), so a verdict can be tied to the content we stored at upload.


@dataclass(frozen=True)
class ScanLogEntry:
    result: ScanResult
    etag: str  # normalized, see `normalize_etag`


def normalize_etag(raw: str) -> str:
    """Blob ETags come back quoted from the SDK and unquoted in the log: compare them without quotes, in lower case."""
    return raw.strip().strip('"').lower()


_LOG_RESULTS = {"no threats found": Verdict.CLEAN, "malicious": Verdict.MALICIOUS}


def parse_log_row(result_type: str, details: str | None, etag: str, finished_at: datetime | None) -> ScanLogEntry:
    """One row of the log. `Error` rows carry the SAM code inside a small JSON text in ScanResultDetails."""
    kind = _LOG_RESULTS.get(result_type.strip().lower())
    if kind is not None:
        result = ScanResult(kind, None, finished_at)
    else:
        m = re.search(r"(SAM\d+)", details or "")
        code = m.group(1) if m else None
        if code == ENCRYPTED_CODE:
            result = ScanResult(Verdict.ENCRYPTED_ARCHIVE, code, finished_at)
        elif code:
            result = ScanResult(Verdict.NOT_SCANNED, code, finished_at)
        else:
            result = ScanResult(Verdict.UNKNOWN, None, finished_at)
    return ScanLogEntry(result, normalize_etag(etag))
