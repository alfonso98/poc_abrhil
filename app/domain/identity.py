"""Who is calling. Produced by an identity adapter, consumed by every access decision."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Identity:
    user_id: str
    tenant_id: str
    roles: frozenset[str]
