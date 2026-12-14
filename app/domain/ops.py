"""Operational numbers for the dashboard and the alerts (story 16). Read only: it changes nothing."""

from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import config

from .models import AuditLog, DeletionState, FileRecord, FileState, utcnow


def _age_seconds(db: Session, state: FileState) -> float:
    oldest = db.scalar(select(func.min(FileRecord.created_at)).where(FileRecord.state == state.value))
    return round((utcnow() - oldest).total_seconds(), 1) if oldest else 0.0


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))], 1)


def snapshot(db: Session) -> dict[str, Any]:
    """One row of numbers, the same for every caller.

    - counts: files per state (every state is present, 0 when empty)
    - oldest_pending_seconds / oldest_review_seconds: age of the oldest file still waiting (0 when none)
    - pending_deletes: blocked files whose bytes are not yet confirmed deleted
    - stuck_uploads: uploads still not finished after the cleanup time
    - incidents_last_hour, uploads_last_hour
    - verdict_p95_seconds: upload to verdict, files decided in the last hour
    - scanned_bytes_month: bytes sent for scanning since the 1st of the month (an estimate of the Defender cap use)
    """
    now = utcnow()
    hour = now - timedelta(hours=1)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    counts = {s.value: 0 for s in FileState}
    for state, n in db.execute(select(FileRecord.state, func.count()).group_by(FileRecord.state)):
        counts[state] = n
    decided = db.execute(
        select(FileRecord.created_at, FileRecord.scanned_at).where(
            FileRecord.scanned_at.is_not(None), FileRecord.scanned_at >= hour
        )
    ).all()
    return {
        "counts": counts,
        "oldest_pending_seconds": _age_seconds(db, FileState.PENDING_SCAN),
        "oldest_review_seconds": _age_seconds(db, FileState.SCAN_REVIEW_REQUIRED),
        "pending_deletes": db.scalar(
            select(func.count()).where(
                FileRecord.deletion_state.in_([DeletionState.PENDING.value, DeletionState.FAILED.value])
            )
        )
        or 0,
        "stuck_uploads": db.scalar(
            select(func.count()).where(
                FileRecord.state == FileState.UPLOADING.value,
                FileRecord.updated_at < now - timedelta(seconds=config.UPLOAD_TIMEOUT_SECONDS),
            )
        )
        or 0,
        "incidents_last_hour": db.scalar(
            select(func.count()).where(AuditLog.action == "INCIDENT", AuditLog.created_at >= hour)
        )
        or 0,
        "uploads_last_hour": db.scalar(select(func.count()).where(FileRecord.created_at >= hour)) or 0,
        "verdict_p95_seconds": _p95([(s - c).total_seconds() for c, s in decided if s is not None]),
        "scanned_bytes_month": int(
            db.scalar(
                select(func.coalesce(func.sum(FileRecord.size_bytes), 0)).where(
                    FileRecord.created_at >= month_start, FileRecord.state != FileState.UPLOAD_FAILED.value
                )
            )
            or 0
        ),
    }
