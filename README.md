# Relaydesk

Relaydesk is a multi-tenant operations and workflow system.

The repository builds the system outward from the trust boundary: PostgreSQL
row-level security first, then narrow write RPCs and audit history, then an HTTP
API that maps verified token identity onto that boundary.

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

## Third slice: audit log and role boundaries (`sql/003_role_boundaries_audit.sql`)

- `organization_audit_log`: append-only (enforced by trigger, including for the
  table owner), `SELECT`-only for `relaydesk_app`, visible only to active members
  of that organization
- Existing membership RPCs emit audit rows in the same transaction
- `change_membership_role` and `revoke_membership`: owner-only, never assign or
  revoke `owner`, immediate loss of org and audit access on revocation
- Revoked users can be re-invited (`revoked` → `invited`) and must accept again

## Fourth slice: HTTP identity boundary (`src/`)

- Node ESM HTTP API (`src/server.js`) using built-in `node:http`/`node:crypto` and
  `pg` (zero new runtime dependencies), started via `src/main.js`
- Connects strictly through a `relaydesk_app` pool — no admin DB credentials
- Verifies HS256 bearer tokens (`alg`, constant-time signature check, `aud`,
  `exp`, `nbf`, optional `iss`, UUID `sub`, minimum 32-byte secret)
- Sets `app.current_user` with `set_config(..., true)` (transaction-local) inside
  every request transaction; spoofed `X-User-Id` headers, query params, or body
  fields are ignored and pool connections cannot leak identity across requests
- Authorization stays in PostgreSQL (RLS + RPCs); SQLSTATEs map to stable HTTP
  statuses (`400`/`401`/`403`/`404`/`409`/`413`/`422`/`500`) without SQL leakage
- `GET /api/dev/token` is disabled unless `RELAYDESK_DEV_AUTH=true`

### Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/healthz` | Public liveness check |
| `GET` | `/api/me` | Caller's profile (RLS) and memberships (RLS) |
| `POST` | `/api/organizations` | Create organization `{ name }` (creator becomes owner) |
| `POST` | `/api/organizations/:orgId/invitations` | Owner invites `{ email, role }` (`admin`/`member`) |
| `POST` | `/api/invitations/:membershipId/accept` | Invited user accepts their own invitation |
| `PATCH` | `/api/organizations/:orgId/members/:userId` | Owner changes role `{ role }` (`admin`/`member`) |
| `DELETE` | `/api/organizations/:orgId/members/:userId` | Owner revokes member or pending invitation |
| `GET` | `/api/organizations/:orgId/audit` | Organization audit events (active members only) |
| `GET` | `/api/dev/token?sub=<uuid>` | Dev-only token minting (`RELAYDESK_DEV_AUTH=true`) |

36 automated tests in `tests/`:
- 19 PostgreSQL RLS/RPC tests (`tests/rls.test.mjs`)
- 10 HTTP + PostgreSQL integration tests (`tests/api.test.mjs`)
- 7 JWT/bearer unit tests (`tests/auth.test.mjs`)

Next slice: user provisioning and external identity verification (or a thin UI
on top of the HTTP API), plus owner transfer rules.

## Local verification

Start PostgreSQL on port `5433`:

```bash
docker compose up -d
```

Apply the schema and run the tests:

```bash
docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1 -f /dev/stdin < sql/001_init.sql
docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1 -f /dev/stdin < sql/002_membership_write_rpcs.sql
docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1 -f /dev/stdin < sql/003_role_boundaries_audit.sql
npm ci
npm test
```

On PowerShell, pipe the schema instead of using `<`:

```powershell
Get-Content sql\001_init.sql -Raw | docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1
Get-Content sql\002_membership_write_rpcs.sql -Raw | docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1
Get-Content sql\003_role_boundaries_audit.sql -Raw | docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1
```

`npm test` runs test files sequentially (`--test-concurrency=1`) because they
share one local PostgreSQL. Connection strings can be overridden with
`ADMIN_DATABASE_URL` (test setup only) and `APP_DATABASE_URL` (`relaydesk_app`).

## Running the API locally

API configuration (environment variables):

- `RELAYDESK_JWT_SECRET` (required, at least 32 bytes; never commit a real secret)
- `APP_DATABASE_URL` (defaults to local `relaydesk_app` on port `5433`)
- `RELAYDESK_TOKEN_AUDIENCE` (default `relaydesk-api`)
- `RELAYDESK_TOKEN_ISSUER` (optional; enforced when set)
- `RELAYDESK_DEV_AUTH` (`true` enables `/api/dev/token`; default off)
- `HOST` (default `127.0.0.1`) and `PORT` (default `8090`, avoiding Fieldproof's `8080`)

Example local session (PowerShell):

```powershell
# 1. Generate an ephemeral local-only secret and start the API with dev tokens on.
$env:RELAYDESK_JWT_SECRET = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$env:RELAYDESK_DEV_AUTH = "true"
npm run start:api
```

In a second PowerShell terminal:

```powershell
# 2. Provision a local user (user provisioning itself is not an API yet).
$sql = "INSERT INTO users (email, full_name) VALUES ('dev@example.com', 'Dev User') ON CONFLICT (email) DO UPDATE SET full_name = EXCLUDED.full_name RETURNING id"
$userId = ($sql | docker compose exec -T postgres psql -U postgres -d relaydesk -At -f /dev/stdin).Trim()

# 3. Mint a dev token and call the API.
$token = (Invoke-RestMethod "http://127.0.0.1:8090/api/dev/token?sub=$userId").token
$headers = @{ Authorization = "Bearer $token" }
Invoke-RestMethod -Headers $headers -Method Post -Uri "http://127.0.0.1:8090/api/organizations" -ContentType "application/json" -Body '{"name":"Acme Ops"}'
Invoke-RestMethod -Headers $headers -Uri "http://127.0.0.1:8090/api/me"
```

On bash, use `openssl rand -base64 32` for the secret and standard `curl` calls.

## Repository layout

```text
sql/      schema, RLS policies, and write RPCs
src/      HTTP API (auth, per-request transaction helper, server, CLI entry)
tests/    JWT unit tests and PostgreSQL-backed RLS, RPC, and HTTP tests
docs/adr/ architecture decisions
```

- [ADR 0001](docs/adr/0001-rls-trust-boundary.md) — RLS isolation model
- [ADR 0002](docs/adr/0002-membership-write-rpcs.md) — write-authorization boundary
- [ADR 0003](docs/adr/0003-role-boundaries-audit-log.md) — audit log and role boundaries
- [ADR 0004](docs/adr/0004-http-identity-boundary.md) — HTTP identity and transaction-local RLS context
