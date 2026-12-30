# ADR 0005: Same-origin web UI and roster read boundary

- Status: Accepted
- Date: 2026-12-30

## Context

Slices 1-4 established PostgreSQL RLS (ADR 0001), write RPCs (ADR 0002), audit
history and role boundaries (ADR 0003), and an HS256 bearer-token HTTP API
(ADR 0004). A thin browser UI on top of that API raises three specific boundary
questions:

1. **Roster reads without widening table RLS.** Role-change and revocation
   endpoints take a target `:userId`, but the `memberships` SELECT policy is
   self-only (`user_id = app.current_user`) and `users` is self-only. A
   self-referencing policy on `memberships` (or a policy subquery against
   `memberships` itself) risks PostgreSQL's "infinite recursion detected in
   policy" failure, and widening table SELECT exposes raw rows everywhere.
2. **Browser entry point vs. bearer-only API.** A browser navigating to `/`
   cannot attach an `Authorization` header, yet static files must never become a
   path-traversal or source-exposure hole, and any script on the page executes in
   the origin that holds API tokens.
3. **Token storage and dev sign-in.** Storing tokens in cookies would add ambient
   credentials and CSRF concerns that bearer headers avoid; dev token minting is
   opt-in and must not appear in normal deployments.

## Decision

- **Zero-build, same-origin vanilla ESM UI (`src/web/`)** served by the existing
  Node HTTP process (`src/web-static.js`). No bundler, framework, or new runtime
  dependencies. Same-origin `fetch` means no CORS support is enabled.
- **Exact static allowlist, outside auth, GET/HEAD only:** only `/`,
  `/index.html`, `/app.js`, `/view-model.js`, `/styles.css`, and `/favicon.svg`
  map to fixed filenames inside `src/web/` via a `Map`. User-supplied paths are
  never joined to filesystem paths, so traversal and reads of `package.json`,
  `sql/`, or `src/` files are impossible. Every other path (including `POST /`)
  falls through to the normal bearer-token gate. These static files contain only
  markup and client logic, never tenant data.
- **Strict CSP and XSS-safe rendering:**
  - Every static response sends `Content-Security-Policy` with
    `default-src 'none'`, `script-src 'self'`, `style-src 'self'`,
    `connect-src 'self'`, `img-src 'self'`, `object-src 'none'`,
    `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`, plus
    `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and
    `Cache-Control: no-store`. There is no `'unsafe-inline'` or `'unsafe-eval'`.
  - HTML contains no inline `<script>`, `style=` attributes, or `on*` handlers.
    Visibility toggling uses the DOM `hidden` property rather than inline styles
    so `style-src 'self'` holds.
  - `app.js` builds all dynamic nodes with `document.createElement` and
    `textContent` (never `innerHTML` with server data), so untrusted strings in
    org names, emails, or audit details render as text only.
- **Token handling:** tokens live in `sessionStorage` (per-tab, cleared when the
  tab closes) and are sent as explicit `Authorization: Bearer` headers. They are
  never placed in cookies or URLs. Because browsers never attach credentials
  ambiently, CSRF on API writes is not applicable, and two tabs can sign in as
  different users to exercise RLS side by side.
- **Roster via a narrow read RPC (`sql/004_roster_read_rpc.sql`):**
  `list_organization_members(p_organization_id uuid)` is a `STABLE`
  `SECURITY DEFINER` function owned by `relaydesk_rpc` (`NOLOGIN BYPASSRLS
  NOSUPERUSER`) with `search_path = pg_catalog, public`, `EXECUTE` revoked from
  `PUBLIC` and granted only to `relaydesk_app`. It checks explicitly that the
  transaction-local caller (`current_user_id()`) is an **active** member of the
  organization; otherwise it returns an empty set. Over HTTP,
  `GET /api/organizations/:orgId/members` returns `200 { members: [] }` for
  non-active callers (invited, revoked, outsider, or unknown org), matching the
  audit-log endpoint's no-existence-leak behavior. Table RLS policies on
  `memberships` and `users` are unchanged, and `relaydesk_app` remains
  SELECT-only on tables.
- **Supporting read additions (all RLS-scoped):**
  - `GET /api/me` now also returns `organizations` (`SELECT id, name FROM
    organizations` under RLS, so only active-member orgs appear) and includes
    `id` in each `memberships` row so clients can call
    `POST /api/invitations/:membershipId/accept`.
  - `GET /api/public-config` (public, unauthenticated) returns
    `{ devAuthEnabled }` so the UI shows the dev-token sign-in form only when
    `RELAYDESK_DEV_AUTH=true`. `GET /api/dev/token` itself is unchanged.
- **UI is a convenience, never an authority:** client helpers in `view-model.js`
  (`memberRowView`) mirror RPC rules to hide controls the caller cannot use, but
  PostgreSQL RLS and RPC checks decide every operation. After every mutation
  (and after action errors) the UI re-reads `/api/me` plus roster/audit so role
  changes and revocations are reflected from server state immediately.

## Alternatives considered

- **Widen `memberships` / `users` SELECT policies to org members:** rejected.
  Self-referencing `memberships` policies trigger recursive RLS errors in
  PostgreSQL, and widening table SELECT exposes raw rows to any future query bug
  instead of a fixed, minimal projection.
- **Client-side framework / bundler (React + Vite) or separate static host:**
  rejected for this slice. It would add toolchains and dependencies, introduce
  CORS configuration, and separate UI hosting from the API trust boundary.
  Native ES modules run directly in browsers and `view-model.js` imports cleanly
  in `node:test` with no DOM emulator.
- **Cookie-backed sessions or `localStorage` tokens:** cookie sessions would
  introduce CSRF and diverge from ADR 0004's bearer model; `localStorage`
  persists tokens across browser restarts and shares them across all tabs,
  whereas `sessionStorage` is tab-scoped and ephemeral.

## Consequences

- 45 automated tests: 20 PostgreSQL RLS/RPC tests, 12 HTTP + PostgreSQL
  integration tests, 7 JWT/bearer unit tests, and 6 pure UI view-model unit tests.
- The HTML/JS/CSS shell is publicly fetchable; it contains no secrets or tenant
  data. Every `/api/*` data route (except `/api/public-config` and opt-in
  `/api/dev/token`) still requires a verified bearer token.
- Pending invitees see only the organization UUID on their invitation card until
  they accept, because RLS intentionally hides `organizations` rows from
  non-active members (ADR 0001).
- Any active member (owner, admin, or member) can read the roster and audit log;
  only owners can invite, change roles, or revoke. Revoked memberships stay
  visible in the roster for transparency to active members.
