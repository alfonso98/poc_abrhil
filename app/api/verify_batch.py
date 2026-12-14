"""The checking behind POST /verify (story 13): many files, a few at a time, each with its own database session.

A session is not safe to share between threads, so every worker opens its own. The number of workers is bounded
(`VERIFY_WORKERS`) so a 100-file call cannot flood storage or the scan log.
"""

import logging
from concurrent.futures import ThreadPoolExecutor

from app import config
from app.db import SessionLocal
from app.domain import service
from app.domain.models import FileRecord, FileState
from app.domain.ports import Ports

log = logging.getLogger(__name__)

# Final states cannot change, so there is nothing to ask storage about.
_NEEDS_CHECK = (FileState.PENDING_SCAN.value, FileState.SCAN_REVIEW_REQUIRED.value, FileState.CLEAN.value)


def check_files(files: list[FileRecord], ports: Ports, correlation_id: str) -> dict[str, tuple[FileRecord, bool]]:
    """For each file: its state after syncing, and whether it could be confirmed right now.

    One file failing (storage down, a bug) never fails the others: that file is reported as not confirmed.
    """
    results: dict[str, tuple[FileRecord, bool]] = {f.id: (f, True) for f in files if f.state not in _NEEDS_CHECK}
    todo = [f for f in files if f.state in _NEEDS_CHECK]

    def one(f: FileRecord) -> tuple[FileRecord, bool]:
        try:
            with SessionLocal() as db:
                fresh = db.get(FileRecord, f.id)
                if fresh is None:
                    return f, False
                updated, confirmed = service.sync_status_checked(db, fresh, ports, correlation_id)
                db.expunge(updated)
                return updated, confirmed
        except Exception as e:
            log.warning("verify could not check file %s: %s", f.id, type(e).__name__)
            return f, False

    if todo:
        with ThreadPoolExecutor(max_workers=max(1, min(config.VERIFY_WORKERS, len(todo)))) as pool:
            for f, outcome in zip(todo, pool.map(one, todo), strict=True):
                results[f.id] = outcome
    return results
