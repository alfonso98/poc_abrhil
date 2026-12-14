"""Structured logs with a correlation id (story 16). Standard library only, so every layer may use it.

One JSON object per line on stdout. The platform collects stdout; nothing here sends data anywhere.

What a log line may carry: event name, level, logger, correlation id, ids (file, tenant) and counts. It never carries
tokens, file bytes, original file names, request bodies or header values. `emit` takes only the field names listed in
ALLOWED_FIELDS and drops the rest, so a new field is a deliberate change in this file.
"""

import contextvars
import json
import logging
import re
import sys
import time
from datetime import UTC, datetime
from typing import Any

correlation_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("correlation_id", default=None)

# Same alphabet and length the audit log column accepts; anything else from a caller is replaced.
_CORRELATION_OK = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

ALLOWED_FIELDS = frozenset(
    {
        "action",
        "result",
        "file_id",
        "tenant_id",
        "state_from",
        "state_to",
        "reason",
        "code",
        "method",
        "route",
        "status",
        "duration_ms",
        "verdict_seconds",
        "counts",
        "oldest_pending_seconds",
        "oldest_review_seconds",
        "pending_deletes",
        "stuck_uploads",
        "incidents_last_hour",
        "uploads_last_hour",
        "scanned_bytes_month",
        "verdict_p95_seconds",
        "synced",
        "uploads_failed",
        "deletes_retried",
        "errors",
        "exception_type",
    }
)


def safe_correlation_id(value: str | None) -> str | None:
    return value if value and _CORRELATION_OK.match(value) else None


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "event": getattr(record, "event", "log"),
            "message": record.getMessage(),
            "correlation_id": getattr(record, "correlation_id", None) or correlation_id_var.get(),
        }
        for key in ALLOWED_FIELDS:
            if hasattr(record, key):
                data[key] = getattr(record, key)
        return json.dumps(data, separators=(",", ":"), default=str)


def configure_logging(level: int = logging.INFO) -> None:
    """JSON lines on stdout for the whole process. Safe to call twice."""
    root = logging.getLogger()
    for h in list(root.handlers):
        if getattr(h, "_abrhil_json", False):
            root.removeHandler(h)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler._abrhil_json = True  # type: ignore[attr-defined]
    root.addHandler(handler)
    root.setLevel(level)
    logging.getLogger("uvicorn.access").disabled = True  # the request event below replaces it (and never has a query)


def emit(logger: logging.Logger, event: str, *, message: str = "", level: int = logging.INFO, **fields: Any) -> None:
    """Log one event with only the allowed, non-sensitive fields."""
    extra: dict[str, Any] = {"event": event, "correlation_id": correlation_id_var.get()}
    extra.update({k: v for k, v in fields.items() if k in ALLOWED_FIELDS and v is not None})
    logger.log(level, message or event, extra=extra)


def now_ms() -> float:
    return time.perf_counter() * 1000
