"""Who is calling. Produced by an identity adapter, consumed by every access decision."""

from dataclasses import dataclass

ROLES = ("user", "admin", "approver")


@dataclass(frozen=True)
class Identity:
    """The caller, as seen for ONE request.

    `tenant_id` is the tenant the request acts on (the x-tenant-id header, already checked to be one of
    `allowed_tenants`). Every query filters by it. `role` is one of ROLES:
    user (own files), admin (every file of each tenant in `allowed_tenants`), approver (only what a grant allows).
    """

    user_id: str
    tenant_id: str
    role: str
    allowed_tenants: frozenset[str]
