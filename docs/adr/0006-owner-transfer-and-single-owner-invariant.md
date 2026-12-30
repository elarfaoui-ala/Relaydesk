# ADR 0006: Atomic owner transfer and single-active-owner invariant

- Status: Accepted
- Date: 2026-12-30

## Context

Under ADR 0002 and ADR 0003, `create_organization` makes the creator an active
`owner` who can never be assigned `owner` via invitation, promoted to `owner` via
`change_membership_role`, or revoked via `revoke_membership`. That prevents
privilege escalation and accidental owner lockout, but also means an organization
can never change hands without direct admin SQL.

Naive ownership transfer has three failure modes:

1. **Dual or zero active owners under concurrency** (two transfers from the same
   owner committing against stale reads, or demoting the old owner and promoting
   the new one as separate commits).
2. **Revocation / role-change races on the recipient** (transfer promoting a user
   whom an owner is concurrently revoking, or an ex-owner revoking the new owner
   immediately after transfer).
3. **Premature or unaudited ownership** (transferring to an `invited` user who has
   not accepted membership, or partial work committing without an audit event).

## Decision

- **`transfer_ownership(p_organization_id uuid, p_target_user_id uuid)` RPC**
  (`sql/005_owner_transfer.sql`): `plpgsql SECURITY DEFINER` owned by
  `relaydesk_rpc` (`NOLOGIN BYPASSRLS NOSUPERUSER`), `search_path` pinned to
  `pg_catalog, public`, `EXECUTE` revoked from `PUBLIC` and granted only to
  `relaydesk_app`. `relaydesk_app` stays `SELECT`-only on all tables.
- **Authorization and target rules:**
  - Caller is identified solely by transaction-local `current_user_id()` and must
    be an **active `owner`** of the organization. Non-owners, missing identity,
    and unknown organizations all fail with `42501` (`403` over HTTP), giving no
    organization-existence oracle to non-owners.
  - Self-transfer (`p_target_user_id = v_actor` or `NULL`) fails with `22023`
    (`400` over HTTP) rather than writing a meaningless audit row.
  - Recipient must hold an **`active` `admin` or `member`** membership in the same
    organization. `invited`, `revoked`, non-member, and unknown recipients all
    fail with `22023` (`400` over HTTP). Ownership is never granted before
    invitation acceptance.
- **Atomic transition semantics:**
  - Recipient becomes `role = 'owner'` with `status` (`active`) and `accepted_at`
    untouched. Actor (previous owner) becomes `role = 'admin'` (still `active`).
  - Previous owner is deliberately **not revoked and not demoted to `member`**:
    transfer moves governance authority without unexpectedly revoking access or
    silently stripping a role. Note that today `admin` and `member` have identical
    non-owner privileges (owner-only RPCs plus active-member RLS reads); choosing
    `admin` for the former owner preserves conventional admin standing if future
    slices give `admin` management powers.
  - Because previous owner becomes `admin`, they **keep** roster and audit read
    access as an active member; the new owner can separately demote or revoke them.
- **Concurrency and invariant enforcement (defense in depth):**
  1. **Partial unique index**
     `memberships_single_active_owner_idx ON memberships (organization_id) WHERE role = 'owner' AND status = 'active'`
     enforces **at most one active `owner` per organization** at the storage level,
     even against direct privileged SQL (`23505`).
  2. **Organization row lock first:** `PERFORM 1 FROM organizations WHERE id = ... FOR UPDATE`
     serializes all `transfer_ownership` calls for one organization. The check
     that the caller is still active `owner` runs **after** this lock, so in Read
     Committed a concurrent loser observes the winner's committed demotion and
     fails with `42501` instead of overwriting the winner.
  3. **Target membership row lock:** target row is read `FOR UPDATE` before
     mutating. Concurrent `revoke_membership` or `change_membership_role` on the
     target either commit first (and transfer sees the updated `status`/`role` and
     rejects non-active targets) or block on transfer and then see `role = 'owner'`
     (and `revoke_membership` refuses with "cannot revoke an owner membership").
     Lock order is always org row then target membership row, with no reverse path.
  4. **Demote-then-promote inside one transaction:** the actor's row is updated to
     `admin` in one `UPDATE` and the target's row to `owner` in the next `UPDATE`.
     The non-deferrable partial unique index is never violated within a statement,
     while MVCC guarantees concurrent readers only ever see committed snapshots
     (old owner before commit, new owner after commit) — never zero or two owners.
     RPCs preserve **at least one** active owner by never revoking or demoting an
     owner except inside `transfer_ownership` (which replaces them atomically in
     the same transaction). The index alone enforces *at most* one; privileged
     direct SQL outside RPCs could still delete rows, which `relaydesk_app` cannot
     do.
- **Auditing in the same transaction:** added `ownership_transferred` to the
  `organization_audit_log.action` CHECK constraint. The audit row has
  `actor_user_id` = previous owner, `subject_user_id` = new owner, and
  `details = { "previous_owner_new_role": "admin" }`. Any rejected transfer rolls
  back every update and writes zero audit rows.
- **HTTP and UI surface:**
  - `POST /api/organizations/:orgId/members/:userId/transfer-ownership` (no body)
    returns `200 { organization_id, previous_owner_user_id, owner_user_id }` and
    uses the existing SQLSTATE-to-HTTP mapping (`401`/`400`/`403`).
  - Roster rows show **Transfer ownership** only to an active `owner` viewing
    active non-owner rows. Clicking asks for explicit confirmation that the
    caller becomes `admin`, then reloads `/api/me` so the previous owner's UI
    immediately drops owner-only controls.

## Alternatives considered

- **Letting `invite_member` or `change_membership_role` assign `owner`:** rejected.
  It splits promotion and demotion across separate operations, permits two active
  owners (or requires fragile client orchestration), and breaks ADR 0003's rule
  that ownership cannot be assigned through general role changes.
- **Demoting previous owner to `member` or revoking them:** rejected as defaults.
  `admin` is the standard post-transfer landing role; revocation would silently
  cut off the previous owner's access as a side effect of a governance transfer.
- **PostgreSQL advisory locks or SERIALIZABLE isolation:** row-level `FOR UPDATE`
  on the existing `organizations` primary key is idiomatic, inspectable with
  `pg_locks`, requires no retry loop, and reuses existing index access.

## Consequences

- 50 automated tests: 24 PostgreSQL RLS/RPC tests (including multi-connection
  concurrent transfer races, rollback checks, and partial unique index checks),
  13 HTTP + PostgreSQL integration tests, 7 JWT unit tests, and 6 view-model unit
  tests.
- Organization ownership can now rotate without SQL access and without a window
  where an organization has two owners or (via RPC) zero owners.
- Previous owners remain `admin` with read access until the new owner changes or
  revokes their membership. An explicit "leave organization" flow (which must
  require owners to transfer ownership first) remains a future slice.
