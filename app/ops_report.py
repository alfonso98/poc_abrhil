"""Print the operational numbers once: `python -m app.ops_report` (read only, JSON on stdout).

Same numbers the reconcile job logs every five minutes, for a person who wants them now:
  kubectl -n file-service create job --from=cronjob/file-service-reconcile ...   (not needed: use this instead)
  kubectl -n file-service exec deploy/file-service-api -- /srv/.venv/bin/python -m app.ops_report
"""

import json

from .db import SessionLocal
from .domain.ops import snapshot


def main() -> None:
    with SessionLocal() as db:
        print(json.dumps(snapshot(db), indent=2))


if __name__ == "__main__":
    main()
