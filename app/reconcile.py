"""Reconcile mode (what the CronJob will run): `uv run python -m app.reconcile`"""
from .db import SessionLocal, init_db
from .service import reconcile

if __name__ == "__main__":
    init_db()
    with SessionLocal() as db:
        print(reconcile(db))
