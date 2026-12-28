# ADR 0003 — Append-only audit log and explicit role boundaries

- Status: Accepted
- Date: 2026-12-28

## Context

ADR 0002 deferred role changes and revocation until an audit log existed. Once
owners change roles or remove members, we need (a) a durable record of who did
what to whom, written atomically with the change, and (b) explicit boundaries so
role administration cannot mint owners, strip owners, or lock out the last
owner. Revocation must also cut off access immediately, not at token expiry.

## Decision

- Add `organization_audit_log` (`organization_id`, `actor_user_id`, `action`,
  `subject_user_id`, `details jsonb`, `created_at`):
  - Append-only via a `BEFORE UPDATE OR DELETE` trigger raising SQLSTATE
    `42501`, so mutations fail even for the table owner or superuser.
  - `relaydesk_app` has `SELECT` only; `relaydesk_rpc` has `INSERT` only on it.
  - Readable only by `active` members of that organization under `FORCE ROW
    LEVEL SECURITY`. Visibility starts at acceptance and ends at revocation.
- Existing RPCs (`create_organization`, `invite_member`, `accept_invitation`)
  insert their audit row inside the same function transaction, so a rolled-back
  write never leaves an audit record and vice versa.
- Add `change_membership_role(organization_id, target_user_id, new_role)`:
  - Caller must be an `active` `owner`; `new_role` must be `admin` or `member`.
  - Target row is locked `FOR UPDATE` and must be `active` and non-`owner`.
  - No-op role changes (`old_role == new_role`) are rejected (`22023`).
  - Records `member_role_changed` with `old_role`/`new_role` in `details`.
- Add `revoke_membership(organization_id, target_user_id)`:
  - Caller must be an `active` `owner` (`admin` cannot revoke yet).
  - Target must exist and be neither `owner` nor already `revoked`.
  - Sets `status = 'revoked'` and `revoked_at = now()`, retaining `role` and prior
    `accepted_at` as history. RLS checks `status = 'active'`, so organization and
    audit-log visibility end in the same transaction.
  - Records `member_revoked` for active members or `invitation_revoked` for
    pending invitations.
- `invite_member` can re-invite a `revoked` membership by resetting that row to
  `invited` with `accepted_at = NULL`, `revoked_at = NULL` and the new role. This
  preserves `UNIQUE (organization_id, user_id)` and keeps a single membership
  row per user per organization.
- RLS SELECT policies on `memberships` are unchanged (own memberships only). The
  new RPCs take `(organization_id, target_user_id)`, so callers never need to
  read other users' membership rows.

## Alternatives considered

- **RLS write policies on `memberships`:** role/owner invariants require reading
  peer membership rows inside a policy on `memberships` itself, risking recursion
  and subtle escalation paths. RPCs keep checks explicit and testable.
- **Deleting membership rows on revoke:** breaks the unique-key reuse and
  audit-subject linkage without extra indirection, and loses in-row state.
- **Generic table audit triggers only:** captures row diffs, but obscures
  business action names (for example `invitation_revoked` vs `member_revoked`)
  and cannot verify actor context that comes from RPC checks. Because
  `relaydesk_app` has no table write privileges, every application write already
  flows through these RPCs.

## Consequences

- 19 PostgreSQL-backed tests cover audit visibility/append-only enforcement,
  role boundaries, immediate revocation of access, re-invitation after
  revocation, invitation revocation, and rollback of failed operations.
- `owner` transfer, owner demotion, and multi-owner management are deliberately
  excluded; only one path to becoming `owner` exists (`create_organization`).
- All `active` members (including `member` role) can read their organization's
  audit log; restricting to owners/admins is a policy decision to revisit once
  audit events include non-membership workflows.
- Audit rows are never purged; retention/archival is an operational concern for
  a later slice.
