"""FastAPI dependencies: the adapters live on app.state, set once at startup by app.main."""

from fastapi import Header, Request

from app.domain.errors import ApiError
from app.domain.identity import Identity
from app.domain.ports import Ports


def get_ports(request: Request) -> Ports:
    ports: Ports = request.app.state.ports
    return ports


def current_identity(
    request: Request,
    authorization: str | None = Header(default=None),
    x_tenant_id: str | None = Header(default=None),
) -> Identity:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise ApiError(401, "AUTH_MISSING_TOKEN", "Missing bearer token.")
    if not x_tenant_id:
        raise ApiError(400, "TENANT_MISSING", "Missing x-tenant-id header.")
    return get_ports(request).identity.validate(authorization[7:].strip(), x_tenant_id)
