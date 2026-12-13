"""Issue a signed token for local runs and the demo: `uv run python -m app.issue_token --user ana --tenants acme`.

The secret is read from IDENTITY_JWT_SECRET (never a command-line argument, so it stays out of shell history).
The token is printed to the screen only. Do not paste tokens into chats or tickets.
"""

import argparse
import sys

from . import config
from .adapters.jwt_identity import issue_token
from .domain.identity import ROLES


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Issue a signed identity token for the file service.")
    p.add_argument("--user", required=True, help="user id (the token's sub)")
    p.add_argument("--role", default="user", choices=ROLES)
    p.add_argument("--tenants", required=True, help="comma-separated tenant ids the user may act on")
    p.add_argument("--hours", type=float, default=8, help="lifetime in hours (default 8)")
    args = p.parse_args(argv)
    if not config.IDENTITY_JWT_SECRET:
        print("IDENTITY_JWT_SECRET is not set.", file=sys.stderr)
        return 2
    tenants = [t.strip() for t in args.tenants.split(",") if t.strip()]
    try:
        token = issue_token(config.IDENTITY_JWT_SECRET, args.user, args.role, tenants, int(args.hours * 3600))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
