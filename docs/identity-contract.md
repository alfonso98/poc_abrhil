# Identity contract

What the file service needs from "who is calling". Today `app/adapters/jwt_identity.py` meets it with signed tokens from
our own issuer. The real Knox adapter must meet the same contract so nothing else changes. **It is needed before real
pilot users sign in**: the simplified issuer is for development, demos and tests.

## The port

```python
class IdentityProvider(Protocol):
    def validate(self, token: str, tenant_id: str) -> Identity: ...

Identity(user_id: str, tenant_id: str, role: str, allowed_tenants: frozenset[str])
```

- `token`: the bearer token exactly as sent. `tenant_id`: the `x-tenant-id` header.
- `user_id`: stable id of the person. Used for ownership, so it must never change for the same person.
- `role`: `user`, `admin` or `approver`. Anything else is an invalid token.
- `allowed_tenants`: every tenant this person may act on (at least one). `tenant_id` of the result is the one for this call.

## Rules the adapter must keep

1. Token missing, malformed, unsigned, wrongly signed or expired: raise `ApiError("AUTH_INVALID_TOKEN")` (401). Say nothing
   more about why. A missing header is handled before the adapter (`AUTH_MISSING_TOKEN`).
2. `tenant_id` not in the person's tenants: raise `ApiError("TENANT_MISMATCH")` (403). Never fall back to another tenant.
3. Map the Knox roles to the three roles above in one place, and refuse people whose role cannot be mapped.
4. Never log or echo the token. Never put it in an audit row, an error message or a metric label.
5. Keep ids to 1-64 characters (letters, digits, `_ . @ -`): they are stored in 64-character columns and used in blob paths.
6. A slow or unreachable Knox must fail closed (401 or 503), never allow.

## Signed-token format used today

HS256 JWT with `sub` (user id), `role`, `tenants` (list), `exp` (required) and `iat`. Secret in `IDENTITY_JWT_SECRET`
(32 bytes minimum; development values start with `dev-` and are refused in production). Only HS256 is accepted, so
`alg: none` and algorithm switching do not work.

## Open

Knox endpoint, token format, role names and tenant model are unknown until the stakeholder shares the documentation.
When they do: write `app/adapters/knox_identity.py`, add it to `IDENTITY_ADAPTERS` in `app/wiring.py`, and run the same
tests in `tests/test_identity.py` against it.
