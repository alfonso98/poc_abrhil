"""Reconcile mode (APP_MODE=reconcile, what the CronJob runs): `uv run python -m app.reconcile [--tenant T] [--batch N]`

One pass, then exit. Two passes never overlap: a PostgreSQL advisory lock is held for the whole run, so a second
job that starts while the first is still working exits at once without touching anything (the CronJob also forbids
overlap, this is the second safeguard). Exit code 0: the pass finished and no file failed. 1: at least one file
failed (the others were still handled). 2: the pass could not run at all.
"""

import argparse
import json
import logging
import sys

from sqlalchemy import text

from . import config
from .db import SessionLocal, engine
from .domain.ports import Ports
from .domain.service import reconcile
from .wiring import build_ports

log = logging.getLogger(__name__)

LOCK_KEY = 7_361_014  # any number, as long as nothing else in this database uses it


def run(ports: Ports, batch: int = config.RECONCILE_BATCH, tenant_id: str | None = None) -> int:
    with engine.connect() as lock_conn:
        got = lock_conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": LOCK_KEY}).scalar()
        if not got:
            print(json.dumps({"skipped": "another reconcile run is in progress"}))
            return 0
        try:
            with SessionLocal() as db:
                counts = reconcile(db, ports, batch=batch, tenant_id=tenant_id)
            print(json.dumps(counts))
            return 1 if counts["errors"] else 0
        finally:
            lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": LOCK_KEY})
            lock_conn.commit()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="One reconcile pass.")
    parser.add_argument("--batch", type=int, default=config.RECONCILE_BATCH)
    parser.add_argument("--tenant", default=None, help="only this tenant")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    try:
        code = run(build_ports(), batch=args.batch, tenant_id=args.tenant)
    except Exception as e:
        log.error("reconcile could not run: %s", type(e).__name__)
        code = 2
    sys.exit(code)


if __name__ == "__main__":
    main()
