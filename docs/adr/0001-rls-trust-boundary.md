# ADR 0001 — Tenant isolation starts at PostgreSQL RLS

- Status: Accepted
- Date: 2026-12-22

## Context

Relaydesk is multi-tenant: users belong to organizations, and organization data must never leak across tenant boundaries. Application-layer `WHERE` clauses are easy to forget in a growing codebase, especially when onboarding flows need to read memberships before a tenant is selected.

## Decision

Start with the database as the hard isolation boundary:

- Every tenant table (`organizations`, `memberships`) plus `users` uses `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
- Runtime connections use `relaydesk_app`: `NOSUPERUSER NOBYPASSRLS`, granted `SELECT` only.
- Identity comes from the transaction-local setting `app.current_user`. When it is unset, every policy evaluates to false and the database returns no rows (fail closed).
- `users`: a user may read only their own profile.
- `organizations`: a user may read only organizations where they have an `active` membership. An `invited` membership grants no organization access.
- `memberships`: a user may read only their own memberships, including invitations. The policy is SELECT-only so a user cannot create an active membership for themselves.
- A unique constraint on `(organization_id, user_id)` prevents duplicate memberships, and a check constraint ties `accepted_at` to `status = 'active'`.

## Alternatives considered

- **Application filtering only:** one missing predicate leaks another tenant's data.
- **Database per tenant:** stronger isolation, but high operational cost for a small system.
- **Allowing direct client writes via RLS:** early self-service membership policies risk privilege escalation; writes are deliberately closed until authorization RPCs are designed and tested.

## Consequences

- The first slice proves fail-closed reads, active-membership access, invitation exclusion, cross-tenant write denial, and duplicate prevention with 7 PostgreSQL-backed tests.
- There is no API or UI yet; membership write workflows are the next slice.
- Organization roster views require a non-recursive manager policy; they are deferred rather than adding a self-referencing RLS policy that could recurse.

## Follow-ups

- Add narrow write RPCs for creating an organization, inviting a member, and accepting an invitation.
- Add an organization-level audit log before implementing role changes or revocation.
