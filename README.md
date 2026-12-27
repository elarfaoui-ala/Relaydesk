# Relaydesk

Relaydesk is a multi-tenant operations and workflow system.

This repository starts with the trust boundary: a tenant-scoped PostgreSQL data
model and row-level security proven by integration tests before any UI exists.

## First slice: RLS read boundary (`sql/001_init.sql`)

- `users`, `organizations`, and `memberships` tables
- `relaydesk_app`: least-privilege `NOSUPERUSER NOBYPASSRLS` runtime role
- `FORCE ROW LEVEL SECURITY`, fail-closed when `app.current_user` is unset
- Users see only their own profile and memberships
- Organizations are visible only to active members; invitations grant no access
- Direct writes by the app role are denied; duplicate memberships are blocked

## Second slice: membership write RPCs (`sql/002_membership_write_rpcs.sql`)

- `create_organization(name)`: creator becomes an active `owner`
- `invite_member(organization_id, email, role)`: active `owner` only, `admin` or
  `member` role, creates an `invited` membership
- `accept_invitation(membership_id)`: invited user only, exact `invited` →
  `active` transition; organization access begins on acceptance
- `relaydesk_app` keeps `SELECT`-only table access; writes go through
  `SECURITY DEFINER` functions owned by `relaydesk_rpc` with pinned `search_path`
- 14 PostgreSQL-backed tests in `tests/rls.test.mjs`

Next slice: role changes and revocation, gated behind an organization audit log.

## Local verification

Start PostgreSQL on port `5433`:

```bash
docker compose up -d
```

Apply the schema and run the tests:

```bash
docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1 -f /dev/stdin < sql/001_init.sql
docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1 -f /dev/stdin < sql/002_membership_write_rpcs.sql
npm ci
npm test
```

On PowerShell, pipe the schema instead of using `<`:

```powershell
Get-Content sql\001_init.sql -Raw | docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1
Get-Content sql\002_membership_write_rpcs.sql -Raw | docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1
```

Connection strings can be overridden with `ADMIN_DATABASE_URL` and
`APP_DATABASE_URL`.

## Repository layout

```text
sql/      schema, RLS policies, and write RPCs
tests/    PostgreSQL-backed isolation and authorization tests
docs/adr/ architecture decisions
```

See [ADR 0001](docs/adr/0001-rls-trust-boundary.md) for the isolation model and
[ADR 0002](docs/adr/0002-membership-write-rpcs.md) for the write-authorization
boundary.
