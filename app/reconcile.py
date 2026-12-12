"""Reconcile mode (APP_MODE=reconcile, what the CronJob runs): `uv run python -m app.reconcile`"""

from .db import SessionLocal
from .domain.service import reconcile
from .wiring import build_ports


def main() -> None:
    ports = build_ports()
    with SessionLocal() as db:
        print(reconcile(db, ports))


if __name__ == "__main__":
    main()
