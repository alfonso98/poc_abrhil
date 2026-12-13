"""One image, three modes, chosen with APP_MODE: `python -m app`.

api        the HTTP service (default)
reconcile  one reconcile pass, for the CronJob
migrate    apply database migrations, for the migration Job
"""

import os
import sys


def main() -> None:
    mode = os.getenv("APP_MODE", "api")
    if mode == "api":
        import uvicorn

        uvicorn.run(
            "app.main:app",
            host="0.0.0.0",
            port=int(os.getenv("PORT", "8000")),
            proxy_headers=True,
            forwarded_allow_ips="*",
        )
    elif mode == "reconcile":
        from .reconcile import main as reconcile_main

        reconcile_main([])  # settings come from the environment; the exit code tells the CronJob how the pass went
    elif mode == "migrate":
        from .migrate import main as migrate_main

        migrate_main()
    else:
        sys.exit(f"Unknown APP_MODE '{mode}'. Use api, reconcile or migrate.")


if __name__ == "__main__":
    main()
