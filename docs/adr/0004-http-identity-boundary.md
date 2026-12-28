# ADR 0004 — HTTP identity boundary and transaction-local RLS context

- Status: Accepted
- Date: 2026-12-28

## Context

PostgreSQL enforces tenant isolation (ADR 0001) and write authorization
(ADR 0002, ADR 0003) through RLS policies and RPC checks keyed on the
transaction-local setting `app.current_user`. That model is only as trustworthy
as the layer that sets `app.current_user`: if callers can pass a user id header,
reuse another request's pooled connection context, or connect with elevated DB
credentials, RLS is bypassed at the front door.

## Decision

- Build the HTTP API in `src/` on Node ESM with built-in `node:http` and
  `node:crypto` plus `pg` — no new runtime packages. It runs in the existing
  Node toolchain and `npm test` harness.
- **Least-privilege pool:** `createApiServer` receives a `pg.Pool` connected
  exclusively as `relaydesk_app` (`NOSUPERUSER NOBYPASSRLS`, table `SELECT` only,
  `EXECUTE` on RPCs). Admin credentials are never used by the API process.
- **Token verification (`src/auth.js`):**
  - `Authorization: Bearer <token>` (case-insensitive scheme); every other
    credential source is ignored.
  - HS256 only (`alg === 'HS256'`), canonical unpadded base64url segments,
    constant-time HMAC comparison (`timingSafeEqual`) on decoded bytes.
  - Required `aud` matching the configured audience (string or array), required
    finite `exp` with `now < exp`, `nbf` enforced when present (`now >= nbf`),
    and `iss` equality when an issuer is configured.
  - `sub` must be a UUID before any SQL runs, preventing malformed subject
    strings from reaching Postgres `::uuid` casts or queries.
  - Secrets shorter than 32 bytes fail fast at startup. Every token failure
    returns an indistinguishable `401` with `WWW-Authenticate: Bearer`.
- **Transaction-local identity (`src/db.js`):** each authenticated operation
  acquires a client, runs `BEGIN`, then parameterized
  `SELECT set_config('app.current_user', $1, true)` (`is_local = true`) with the
  verified token subject. `COMMIT`/`ROLLBACK` discard the setting before the
  client returns to the pool; if `ROLLBACK` itself fails, the connection is
  destroyed rather than reused. Multi-statement handlers commit atomically and
  roll back partial work on any error.
- **Authorization stays in PostgreSQL:** HTTP handlers call RPCs and plain
  `SELECT`s and let RLS and RPC checks decide authorization. SQLSTATE mapping is
  stable and never returns raw database error text:
  `42501` → `403`, `23505` → `409`, `23503` → `422` (e.g. unprovisioned caller
  subject), `22023`/`22P02` → `400`, anything else → `500` (`internal_error`).
  Queries for an org's audit log return `200 { events: [] }` to non-members via
  RLS rather than revealing organization existence.
- **Endpoints:**
  - Public: `GET /healthz`.
  - Authenticated: `GET /api/me`, `POST /api/organizations`,
    `POST /api/organizations/:orgId/invitations`,
    `GET /api/organizations/:orgId/audit`,
    `POST /api/invitations/:membershipId/accept`,
    `PATCH /api/organizations/:orgId/members/:userId` (role change),
    `DELETE /api/organizations/:orgId/members/:userId` (revoke).
  - Development only: `GET /api/dev/token?sub=<uuid>` exists only when
    `RELAYDESK_DEV_AUTH=true` (default off). Routing happens after auth, so an
    unauthenticated probe gets `401` regardless of whether dev auth is enabled.
- **Hardening and test isolation:** request bodies are capped at 16 KiB with
  object-only JSON parsing, server request/header timeouts are set, default bind
  is `127.0.0.1:8090` (avoiding Fieldproof's `8080`), and `npm test` uses
  `node --test --test-concurrency=1` so DB test files sharing one PostgreSQL do
  not truncate fixtures concurrently.

## Alternatives considered

- **Go API like Fieldproof:** also viable, but keeping Relaydesk on its existing
  Node/`pg`/`node:test` stack avoids a second toolchain and extra CI setup while
  applying the same HS256 verification rules proven in Fieldproof's `auth.go`.
- **Duplicate authorization checks in JavaScript handlers:** risks drift from
  RLS/RPC rules. Keeping PostgreSQL as the single authorization source means a
  forgotten JS check cannot bypass tenant isolation.
- **Per-user DB logins or `SET ROLE` per request:** complicates credential
  management and pool reuse; transaction-local `app.current_user` works on one
  least-privilege login and resets deterministically at transaction end.
- **External JWT library (e.g. `jose`):** would add algorithm breadth (JWKS/RS256)
  we do not use yet. With HS256 symmetric tokens, `node:crypto` covers verification
  with zero added dependencies; asymmetric JWKS support belongs with a real
  external identity provider slice.

## Consequences

- 36 automated tests: 7 JWT/bearer unit tests, 10 HTTP + PostgreSQL integration
  tests (including concurrent pool isolation and spoofing attempts), and the 19
  existing RLS/RPC tests.
- Identity is HS256 shared-secret JWTs only; production SSO/IdP integration
  (JWKS, user provisioning from claims/webhooks) is a future slice.
- A valid token whose subject UUID is not yet in `users` gets `user: null` from
  `/api/me` and `422` from writes that reference `users(id)`.
