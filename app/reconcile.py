"""Reconcile mode (what the CronJob will run): `uv run python -m app.reconcile`"""

from .db import SessionLocal, init_db
from .domain.service import reconcile
from .wiring import build_ports

if __name__ == "__main__":
    ports = build_ports()
    init_db()
    with SessionLocal() as db:
        print(reconcile(db, ports))
