"""Reads Defender's scan log from Log Analytics (story 10 cross-check). Read-only: the service identity has the
`Log Analytics Reader` role on the workspace and cannot write to it."""

import re
from datetime import UTC, datetime, timedelta
from typing import Any

from azure.core.exceptions import AzureError
from azure.monitor.query import LogsQueryClient, LogsQueryStatus

from app import config
from app.domain.errors import StartupError
from app.domain.ports import ScanLogError
from app.domain.scan import ScanLogEntry, normalize_etag, parse_log_row

_PATH = re.compile(r"^[A-Za-z0-9_.@\-]{1,64}/[0-9a-f\-]{36}$")  # same shape the blob adapter accepts
_ETAG = re.compile(r"^0x[0-9a-f]{1,32}$")  # what Azure blob ETags look like once the quotes are gone
_WORKSPACE_ID = re.compile(r"^[0-9a-fA-F\-]{36}$")  # the workspace "customer id" (a GUID), not the resource id

QUERY = """
StorageMalwareScanningResults
| where BlobUri =~ '{uri}'
| where tolower(tostring(BlobEtag)) == '{etag}'
| project ScanResultType = tostring(ScanResultType), ScanResultDetails = tostring(ScanResultDetails),
          BlobEtag = tostring(BlobEtag), ScanFinishedTimeUtc
| order by ScanFinishedTimeUtc asc
"""


class AzureScanLog:
    def __init__(self, client: LogsQueryClient, workspace_id: str, blob_base_url: str, lookback_days: int) -> None:
        self._client = client
        self._workspace_id = workspace_id
        self._base = blob_base_url.rstrip("/")
        self._lookback = timedelta(days=lookback_days)

    @classmethod
    def from_settings(cls) -> "AzureScanLog":
        from azure.identity import DefaultAzureCredential, WorkloadIdentityCredential

        mode = config.AZURE_AUTH
        if mode not in ("workload_identity", "default"):
            raise StartupError("The scan log needs AZURE_AUTH=workload_identity or default (not the emulator).")
        credential: Any = WorkloadIdentityCredential() if mode == "workload_identity" else DefaultAzureCredential()
        workspace, account = config.SCAN_LOG_WORKSPACE_ID, config.AZURE_STORAGE_ACCOUNT_URL
        if not workspace or not _WORKSPACE_ID.match(workspace):
            raise StartupError(
                "SCAN_LOG_WORKSPACE_ID must be the workspace id (a GUID) of the Log Analytics workspace."
            )
        if not account:
            raise StartupError("AZURE_STORAGE_ACCOUNT_URL is required.")
        base = f"{account.rstrip('/')}/{config.AZURE_STORAGE_CONTAINER}"
        return cls(LogsQueryClient(credential), workspace, base, config.SCAN_LOG_LOOKBACK_DAYS)

    def find_scans(self, blob_path: str, etag: str) -> list[ScanLogEntry]:
        clean_etag = normalize_etag(etag)
        # Both values go into the query text, so they must have exactly the shape we generate. Anything else is a bug.
        if not _PATH.match(blob_path) or not _ETAG.match(clean_etag):
            raise ValueError("blob path or ETag has an unexpected shape")
        query = QUERY.format(uri=f"{self._base}/{blob_path}", etag=clean_etag)
        try:
            response = self._client.query_workspace(
                self._workspace_id, query, timespan=(datetime.now(UTC) - self._lookback, datetime.now(UTC))
            )
        except AzureError as e:
            raise ScanLogError(type(e).__name__) from None
        if response.status != LogsQueryStatus.SUCCESS:
            raise ScanLogError("partial or failed query")  # a partial answer could hide the very row we need
        entries: list[ScanLogEntry] = []
        for table in response.tables:
            for row in table.rows:
                finished = row[3] if isinstance(row[3], datetime) else None
                entries.append(parse_log_row(str(row[0]), str(row[1]), str(row[2]), finished))
        return entries
