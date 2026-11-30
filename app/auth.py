"""MOCK of the existing Knox validation endpoint (Q8).

The real contract is still to be confirmed. This adapter hides it behind one function,
so swapping in the real HTTP call touches only this file.
"""
from dataclasses import dataclass

from fastapi import Header

from .errors import ApiError


@dataclass(frozen=True)
class Identity:
    user_id: str
    tenant_id: str
    roles: frozenset[str]


# token -> identity. Two synthetic companies, as the plan asks for local environments.
_FAKE_KNOX: dict[str, Identity] = {
    "token-ana":   Identity("ana",   "acme",   frozenset({"uploader"})),
    "token-beto":  Identity("beto",  "acme",   frozenset({"approver"})),
    "token-dani":  Identity("dani",  "acme",   frozenset({"auditor"})),
    "token-carla": Identity("carla", "globex", frozenset({"uploader"})),
    "token-expired": Identity("old", "acme", frozenset()),  # simulated as expired below
}
_EXPIRED = {"token-expired"}


def validate_with_knox(token: str, tenant_id: str) -> Identity:
    if token in _EXPIRED or token not in _FAKE_KNOX:
        raise ApiError(401, "AUTH_INVALID_TOKEN", "Invalid or expired token.")
    identity = _FAKE_KNOX[token]
    if identity.tenant_id != tenant_id:
        raise ApiError(403, "TENANT_MISMATCH", "Tenant does not match the authenticated identity.")
    return identity


def current_identity(
    authorization: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> Identity:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise ApiError(401, "AUTH_MISSING_TOKEN", "Missing bearer token.")
    if not x_tenant_id:
        raise ApiError(400, "TENANT_MISSING", "Missing x-tenant-id header.")
    return validate_with_knox(authorization[7:].strip(), x_tenant_id)
