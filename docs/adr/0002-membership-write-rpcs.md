# ADR 0002 — Membership writes through narrow SECURITY DEFINER RPCs

- Status: Accepted
- Date: 2026-12-27

## Context

ADR 0001 keeps `relaydesk_app` SELECT-only so no user can create or activate a
membership for themselves. Onboarding still needs three writes: create an
organization, invite a member by email, and accept an invitation. Those flows
must cross the membership boundary before the inviting user shares a tenant with
the invitee, so RLS SELECT policies cannot express them.

## Decision

- Introduce a dedicated `relaydesk_rpc` role: `NOLOGIN BYPASSRLS NOSUPERUSER
  NOCREATEDB NOCREATEROLE`. It owns the write functions and holds only the
  table privileges those functions need. `relaydesk_app` remains SELECT-only
  with `FORCE ROW LEVEL SECURITY` on every tenant table.
- Expose three `SECURITY DEFINER` functions to `relaydesk_app` (all other
  execution revoked from `PUBLIC`), with `search_path` pinned to
  `pg_catalog, public` and no dynamic SQL:
  - `create_organization(name)`: rejects blank names and missing identity;
    inserts the organization and an `active` `owner` membership for
    `app.current_user`.
  - `invite_member(organization_id, email, role)`: requires an `active` `owner`
    membership in that organization; resolves the user by case-insensitive
    email; allows only `admin` or `member`; inserts an `invited` membership
    with `accepted_at IS NULL`.
  - `accept_invitation(membership_id)`: requires `app.current_user`, and updates
    only the caller's own `invited` membership to `active` with `accepted_at`.
    Any other id, owner, or status raises an error.
- Identity remains the transaction-local `app.current_user` set by the server
  from a verified session; no role or tenant argument is trusted from clients.

## Alternatives considered

- **RLS write policies on `relaydesk_app`:** a self-referencing policy over
  `memberships` invites recursion and privilege-escalation bugs during
  onboarding when the tenant does not exist yet.
- **Run migrations/app as a single `BYPASSRLS` owner role:** removes the
  least-privilege boundary that ADR 0001 established.
- **Generic `execute_sql` RPC:** broadens the attack surface; narrow functions
  with fixed SQL keep the authorization rules auditable.

## Consequences

- 14 PostgreSQL-backed tests cover fail-closed reads, direct-write denial,
  owner-only invites, role restrictions, self-only invitation acceptance,
  invitation-to-access timing, and invalid/duplicate transitions.
- The RPC role can read all users and memberships by design; this is confined
  to the three fixed functions.
- Role changes, owner transfer, and revocation are deferred until an
  organization-level audit log exists.
