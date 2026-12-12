"""FAKE of the Knox validation endpoint (Q8). Two synthetic companies, as the plan asks for local setups.

Story 05 replaces this with signed tokens, and a real Knox adapter comes later.
"""

from app.domain.errors import ApiError
from app.domain.identity import Identity

_FAKE_KNOX: dict[str, Identity] = {
    "token-ana": Identity("ana", "acme", frozenset({"uploader"})),
    "token-beto": Identity("beto", "acme", frozenset({"approver"})),
    "token-dani": Identity("dani", "acme", frozenset({"auditor"})),
    "token-carla": Identity("carla", "globex", frozenset({"uploader"})),
    "token-expired": Identity("old", "acme", frozenset()),  # simulated as expired below
}
_EXPIRED = {"token-expired"}


class FakeIdentityProvider:
    def validate(self, token: str, tenant_id: str) -> Identity:
        if token in _EXPIRED or token not in _FAKE_KNOX:
            raise ApiError(401, "AUTH_INVALID_TOKEN", "Invalid or expired token.")
        identity = _FAKE_KNOX[token]
        if identity.tenant_id != tenant_id:
            raise ApiError(403, "TENANT_MISMATCH", "Tenant does not match the authenticated identity.")
        return identity
