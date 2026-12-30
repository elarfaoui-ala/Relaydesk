# Relaydesk

Relaydesk is a multi-tenant operations and workflow system.

The repository builds the system outward from the trust boundary: PostgreSQL
row-level security first, then narrow write RPCs and audit history, an HTTP API
that maps verified token identity onto that boundary, and a thin same-origin
web UI that never becomes an authorization boundary of its own.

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
- `accept_invitation(membership_id)`: invited user only, exact `invited` -> `active`
  transition; organization access begins on acceptance
- `relaydesk_app` keeps `SELECT`-only table access; writes go through
  `SECURITY DEFINER` functions owned by `relaydesk_rpc` with pinned `search_path`

## Third slice: audit log and role boundaries (`sql/003_role_boundaries_audit.sql`)

- `organization_audit_log`: append-only (enforced by trigger, including for the
  table owner), `SELECT`-only for `relaydesk_app`, visible only to active members
  of that organization
- Existing membership RPCs emit audit rows in the same transaction
- `change_membership_role` and `revoke_membership`: owner-only, never assign or
  revoke `owner`, immediate loss of org and audit access on revocation
- Revoked users can be re-invited (`revoked` -> `invited`) and must accept again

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

## Fifth slice: thin web UI and roster read (`src/web/`, `sql/004_roster_read_rpc.sql`)

- Zero-build vanilla ES-module UI served from the same origin as the API on an
  exact file allowlist (`/`, `/app.js`, `/view-model.js`, `/styles.css`, etc.),
  with strict CSP (`default-src 'none'`, no `'unsafe-inline'` or `'unsafe-eval'`)
- Tokens are kept in per-tab `sessionStorage` and sent as `Authorization: Bearer`
  headers — never cookies, never URLs — so two tabs can be different users
- UI renders with `textContent` (no `innerHTML` data injection) and re-reads
  server state after every mutation so revocation/role changes show immediately
- `list_organization_members(org_id)` (`SECURITY DEFINER`, active members only)
  returns an empty set for non-active callers without widening `memberships`
  table RLS or leaking organization existence
- Dev-token sign-in form appears only when `/api/public-config` reports
  `devAuthEnabled: true` (`RELAYDESK_DEV_AUTH=true`)

## Sixth slice: owner transfer (`sql/005_owner_transfer.sql`)

- `transfer_ownership(organization_id, target_user_id)`: active `owner` only;
  moves an **active** `admin`/`member` to `owner` and demotes the caller to `admin`
  in a single transaction (`accepted_at` preserved)
- Partial unique index `memberships_single_active_owner_idx` enforces **at most
  one active owner per organization** at the database level (even for privileged SQL)
- Organization row lock (`FOR UPDATE`) before the owner check serializes concurrent
  transfers: simultaneous calls produce exactly one winner; losers fail with
  `42501` and roll back without side effects
- Self-transfer (`400`) and non-active targets (`invited`, `revoked`, non-members;
  `400`) are rejected; non-owners get `403` (no org-existence oracle)
- Writes an `ownership_transferred` audit event in the same transaction; former
  owner retains `admin` read access until changed by the new owner
- Web UI shows **Transfer ownership** on active non-owner roster rows for owners
  (with confirmation), then reloads so former-owner controls disappear immediately

### Endpoints and static routes

| Method | Path | Purpose | Auth |
| --- | --- | --- | --- |
| `GET`/`HEAD` | `/`, `/index.html`, `/app.js`, `/view-model.js`, `/styles.css`, `/favicon.svg` | Allowlisted static web shell (strict CSP) | Public |
| `GET` | `/healthz` | Liveness check | Public |
| `GET` | `/api/public-config` | `{ devAuthEnabled }` feature flag for the UI | Public |
| `GET` | `/api/me` | Caller's profile, own memberships (`id`, `organization_id`, `role`, `status`, timestamps), and RLS-visible `organizations` | Bearer |
| `POST` | `/api/organizations` | Create organization `{ name }` (creator becomes owner) | Bearer |
| `GET` | `/api/organizations/:orgId/members` | Roster via `list_organization_members` (active members only; `200 { members: [] }` otherwise) | Bearer |
| `POST` | `/api/organizations/:orgId/invitations` | Owner invites `{ email, role }` (`admin`/`member`) | Bearer |
| `POST` | `/api/invitations/:membershipId/accept` | Invited user accepts their own invitation | Bearer |
| `PATCH` | `/api/organizations/:orgId/members/:userId` | Owner changes role `{ role }` (`admin`/`member`) | Bearer |
| `DELETE` | `/api/organizations/:orgId/members/:userId` | Owner revokes member or pending invitation | Bearer |
| `POST` | `/api/organizations/:orgId/members/:userId/transfer-ownership` | Owner transfers ownership to active `userId` (caller becomes `admin`) | Bearer |
| `GET` | `/api/organizations/:orgId/audit` | Organization audit events (active members only) | Bearer |
| `GET` | `/api/dev/token?sub=<uuid>` | Dev-only token minting (`RELAYDESK_DEV_AUTH=true`) | Dev mode only |

50 automated tests in `tests/`:
- 24 PostgreSQL RLS/RPC tests (`tests/rls.test.mjs`)
- 13 HTTP + PostgreSQL integration tests (`tests/api.test.mjs`)
- 7 JWT/bearer unit tests (`tests/auth.test.mjs`)
- 6 pure UI view-model unit tests (`tests/view-model.test.mjs`)

Next slices: user provisioning and external identity verification (JWKS/IdP),
plus an explicit self-leave flow (requiring owners to transfer ownership first).

## Local verification

Start PostgreSQL on port `5433`:

```bash
docker compose up -d
```

Apply all migrations in order:

```bash
for f in sql/001_init.sql sql/002_membership_write_rpcs.sql sql/003_role_boundaries_audit.sql sql/004_roster_read_rpc.sql sql/005_owner_transfer.sql; do
  docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1 -f /dev/stdin < "$f"
done
```

On PowerShell, pipe each file instead of using `<`:

```powershell
$files = @(
  "sql/001_init.sql",
  "sql/002_membership_write_rpcs.sql",
  "sql/003_role_boundaries_audit.sql",
  "sql/004_roster_read_rpc.sql",
  "sql/005_owner_transfer.sql"
)
foreach ($f in $files) {
  Get-Content $f -Raw | docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1
}
```

Install dependencies and run the tests:

```bash
npm ci
npm test
```

`npm test` runs test files sequentially (`--test-concurrency=1`) because they
share one local PostgreSQL. Connection strings can be overridden with
`ADMIN_DATABASE_URL` (test setup only) and `APP_DATABASE_URL` (`relaydesk_app`).

## Running the API and web UI locally

API configuration (environment variables):

- `RELAYDESK_JWT_SECRET` (required, at least 32 bytes; never commit a real secret)
- `APP_DATABASE_URL` (defaults to local `relaydesk_app` on port `5433`)
- `RELAYDESK_TOKEN_AUDIENCE` (default `relaydesk-api`)
- `RELAYDESK_TOKEN_ISSUER` (optional; enforced when set)
- `RELAYDESK_DEV_AUTH` (`true` enables `/api/dev/token` and the UI's dev sign-in
  form; default off)
- `HOST` (default `127.0.0.1`) and `PORT` (default `8090`, avoiding Fieldproof's
  `8080`)

### Web UI walkthrough (PowerShell 5.1/7 compatible)

```powershell
# 1. Generate an ephemeral local-only secret and start API + UI with dev tokens on.
$env:RELAYDESK_JWT_SECRET = node -e "process.stdout.write(require('crypto').randomBytes(32).toString('base64'))"
$env:RELAYDESK_DEV_AUTH = "true"
npm run start:api
```

In a second PowerShell terminal, provision two local users (user provisioning
itself is not an API yet):

```powershell
$sql = @"
INSERT INTO users (email, full_name) VALUES
  ('alice@example.com', 'Alice Owner'),
  ('bob@example.com', 'Bob Member')
ON CONFLICT (email) DO UPDATE SET full_name = EXCLUDED.full_name
RETURNING id, email;
"@
$sql | docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1
```

Then open **http://127.0.0.1:8090/**:

1. In Tab 1, paste Alice's `id` into **Local development sign-in** and click
   **Get dev token & sign in**. Create an organization (you become `owner`) and
   invite `bob@example.com` as `member` (or `admin`).
2. Open a second browser tab on the same URL and sign in as Bob (using his UUID).
   Because tokens live in per-tab `sessionStorage`, Tab 1 stays signed in as
   Alice. Bob sees the pending invitation with only the organization UUID (RLS
   hides the org name until acceptance). Click **Accept invitation**.
3. In Tab 1, click **Refresh** (or the organization name): Bob now appears as an
   active member. Promote him, change roles, or revoke access. Every action adds
   an entry to the append-only audit log.
4. Click **Refresh** in Tab 2 after a revocation: the organization immediately
   disappears from Bob's active list and roster/audit access returns empty sets.
5. To try **owner transfer**, re-invite Bob (revoked users can be re-invited) and
   have him accept again. In Tab 1 click **Transfer ownership** on Bob's row and
   confirm: Bob becomes `owner` and Alice becomes `admin` (owner-only buttons
   disappear in Tab 1 on reload, and `ownership_transferred` appears in the audit
   log). Bob can then transfer ownership back to Alice (now an active `admin`).

On bash, use `openssl rand -base64 32` for the secret.

### Calling the API directly

```powershell
# Uses the running API from above.
$userId = "11111111-1111-1111-1111-111111111111" # or any provisioned user UUID
"INSERT INTO users (id, email, full_name) VALUES ('$userId', 'dev@example.com', 'Dev User') ON CONFLICT (id) DO NOTHING" |
  docker compose exec -T postgres psql -U postgres -d relaydesk -v ON_ERROR_STOP=1

$token = (Invoke-RestMethod "http://127.0.0.1:8090/api/dev/token?sub=$userId").token
$headers = @{ Authorization = "Bearer $token" }
Invoke-RestMethod -Headers $headers -Method Post -Uri "http://127.0.0.1:8090/api/organizations" -ContentType "application/json" -Body '{"name":"Acme Ops"}'
Invoke-RestMethod -Headers $headers -Uri "http://127.0.0.1:8090/api/me"
```

## Repository layout

```text
sql/         schema, RLS policies, write RPCs, roster read, owner transfer
src/         HTTP API (auth, per-request transaction helper, server, CLI entry)
src/web/     zero-build static web UI (HTML, CSS, DOM app, pure view-model)
tests/       JWT unit tests, PostgreSQL RLS/RPC and HTTP tests, view-model tests
docs/adr/    architecture decision records
```

- [ADR 0001](docs/adr/0001-rls-trust-boundary.md) -> RLS isolation model
- [ADR 0002](docs/adr/0002-membership-write-rpcs.md) -> write-authorization boundary
- [ADR 0003](docs/adr/0003-role-boundaries-audit-log.md) -> audit log and role boundaries
- [ADR 0004](docs/adr/0004-http-identity-boundary.md) -> HTTP identity and transaction-local RLS context
- [ADR 0005](docs/adr/0005-web-ui-and-roster-boundary.md) -> same-origin web UI and roster read boundary
- [ADR 0006](docs/adr/0006-owner-transfer-and-single-owner-invariant.md) -> atomic owner transfer and single-active-owner invariant
