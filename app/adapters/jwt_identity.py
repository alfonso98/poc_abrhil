"""Simplified identity until the Knox endpoint and documentation exist (story 05).

Signed tokens (JWT, HS256) with the claims `sub` (user id), `role`, `tenants` (list) and `exp`. The signing secret
comes from the environment or the secret store, never from the repository. This is real cryptography, but the tokens
come from our own issuer (`python -m app.issue_token`), not from Knox: a real Knox adapter must replace it before real
pilot users sign in. The contract that adapter has to meet is in docs/identity-contract.md.

Tokens are never logged and never echoed in an error.
"""

import re
import time
from collections.abc import Sequence

import jwt

from app.domain.errors import ApiError, StartupError
from app.domain.identity import ROLES, Identity

ALGORITHM = "HS256"
MIN_SECRET_BYTES = 32
_ID = re.compile(r"^[A-Za-z0-9_.@\-]{1,64}$")  # fits the 64-character database columns


def check_secret(secret: str | None, production: bool) -> str:
    if not secret:
        raise StartupError("IDENTITY_JWT_SECRET is not set. Set it from the secret store (or a local .env).")
    if len(secret.encode()) < MIN_SECRET_BYTES:
        raise StartupError(f"IDENTITY_JWT_SECRET must be at least {MIN_SECRET_BYTES} bytes.")
    if production and secret.startswith("dev-"):
        raise StartupError("Refusing to start in production with a development IDENTITY_JWT_SECRET.")
    return secret


def issue_token(
    secret: str, user_id: str, role: str, tenants: Sequence[str], ttl_seconds: int = 8 * 3600, now: float | None = None
) -> str:
    """Used by the token script and by tests. Applies the same rules the validator enforces."""
    if role not in ROLES:
        raise ValueError(f"role must be one of {', '.join(ROLES)}")
    if not _ID.match(user_id) or not tenants or not all(_ID.match(t) for t in tenants):
        raise ValueError("user id and tenant ids must be 1-64 characters: letters, digits, _ . @ -")
    issued = int(time.time() if now is None else now)
    claims = {"sub": user_id, "role": role, "tenants": list(tenants), "iat": issued, "exp": issued + ttl_seconds}
    return jwt.encode(claims, secret, algorithm=ALGORITHM)


class LocalJwtIdentityProvider:
    def __init__(self, secret: str) -> None:
        self._secret = secret

    def validate(self, token: str, tenant_id: str) -> Identity:
        try:
            claims = jwt.decode(
                token,
                self._secret,
                algorithms=[ALGORITHM],  # fixed list: "alg: none" and algorithm switching are rejected
                options={"require": ["exp", "sub"]},
            )
        except jwt.PyJWTError:
            raise ApiError("AUTH_INVALID_TOKEN") from None  # signature, expiry, format: the caller learns nothing more
        user, role, tenants = claims.get("sub"), claims.get("role"), claims.get("tenants")
        if (
            not isinstance(user, str)
            or not _ID.match(user)
            or role not in ROLES
            or not isinstance(tenants, list)
            or not tenants
            or not all(isinstance(t, str) and _ID.match(t) for t in tenants)
        ):
            raise ApiError("AUTH_INVALID_TOKEN")
        if tenant_id not in tenants:
            raise ApiError("TENANT_MISMATCH")
        return Identity(user_id=user, tenant_id=tenant_id, role=role, allowed_tenants=frozenset(tenants))
