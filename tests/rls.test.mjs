import test from "node:test";
import assert from "node:assert/strict";
import pg from "pg";

const { Client } = pg;

const admin = new Client({
  connectionString:
    process.env.ADMIN_DATABASE_URL ??
    "postgres://postgres:postgres@127.0.0.1:5433/relaydesk",
});

const app = new Client({
  connectionString:
    process.env.APP_DATABASE_URL ??
    "postgres://relaydesk_app:relaydesk_app@127.0.0.1:5433/relaydesk",
});

const ids = {
  alice: "11111111-1111-1111-1111-111111111111",
  bob: "22222222-2222-2222-2222-222222222222",
  carol: "33333333-3333-3333-3333-333333333333",
  dave: "44444444-4444-4444-4444-444444444444",
  orgA: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  orgB: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
};

async function asUser(client, userId, fn) {
  await client.query("BEGIN");
  if (userId) {
    await client.query("SELECT set_config('app.current_user', $1, true)", [userId]);
  }
  try {
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  }
}

function expectErrorCode(code) {
  return (err) => {
    assert.equal(err.code, code, `expected SQLSTATE ${code}, got ${err.code}: ${err.message}`);
    return true;
  };
}

test.before(async () => {
  await admin.connect();
  await app.connect();

  // TRUNCATE avoids row-level DELETE triggers on the append-only audit log.
  await admin.query("TRUNCATE organization_audit_log, memberships, organizations, users CASCADE");

  await admin.query(
    `INSERT INTO users (id, email, full_name) VALUES
      ($1, 'alice@example.com', 'Alice'),
      ($2, 'bob@example.com', 'Bob'),
      ($3, 'carol@example.com', 'Carol'),
      ($4, 'dave@example.com', 'Dave')`,
    [ids.alice, ids.bob, ids.carol, ids.dave],
  );
  await admin.query(
    `INSERT INTO organizations (id, name, created_by) VALUES
      ($1, 'Org A', $3),
      ($2, 'Org B', $4)`,
    [ids.orgA, ids.orgB, ids.alice, ids.bob],
  );
  await admin.query(
    `INSERT INTO memberships (organization_id, user_id, role, status, accepted_at) VALUES
      ($1, $3, 'owner', 'active', now()),
      ($1, $5, 'admin', 'active', now()),
      ($2, $4, 'owner', 'active', now()),
      ($2, $3, 'member', 'invited', NULL)`,
    [ids.orgA, ids.orgB, ids.alice, ids.bob, ids.carol],
  );
});

test.after(async () => {
  await app.end();
  await admin.end();
});

test("user sees only their own profile", async () => {
  const rows = await asUser(app, ids.alice, (c) => c.query("SELECT id FROM users ORDER BY id"));
  assert.deepEqual(rows.rows.map((r) => r.id), [ids.alice]);
});

test("user sees only organizations they actively belong to", async () => {
  const rows = await asUser(app, ids.alice, (c) =>
    c.query("SELECT id FROM organizations ORDER BY id"),
  );
  assert.deepEqual(rows.rows.map((r) => r.id), [ids.orgA]);
});

test("invited membership does not grant organization access", async () => {
  const rows = await asUser(app, ids.alice, (c) =>
    c.query("SELECT id FROM organizations WHERE id = $1", [ids.orgB]),
  );
  assert.equal(rows.rowCount, 0);
});

test("user sees only their own memberships (including invited)", async () => {
  const rows = await asUser(app, ids.alice, (c) =>
    c.query("SELECT organization_id, status FROM memberships ORDER BY organization_id"),
  );
  assert.deepEqual(rows.rows, [
    { organization_id: ids.orgA, status: "active" },
    { organization_id: ids.orgB, status: "invited" },
  ]);
});

test("missing identity context fails closed", async () => {
  for (const table of ["users", "organizations", "memberships", "organization_audit_log"]) {
    const rows = await asUser(app, null, (c) => c.query(`SELECT id FROM ${table}`));
    assert.equal(rows.rowCount, 0, `${table} should leak no rows without an identity`);
  }
});

test("direct table writes are denied to the app role", async () => {
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query(
        `INSERT INTO memberships (organization_id, user_id, role, status, accepted_at)
         VALUES ($1, $1, 'member', 'active', now())`,
        [ids.bob],
      ),
    ),
    expectErrorCode("42501"),
  );
});

test("duplicate membership is rejected by constraint", async () => {
  await assert.rejects(
    admin.query(
      `INSERT INTO memberships (organization_id, user_id, role, status, accepted_at)
       VALUES ($1, $2, 'member', 'active', now())`,
      [ids.orgA, ids.alice],
    ),
    expectErrorCode("23505"),
  );
});

test("create_organization makes the creator an active owner visible only to them", async () => {
  const created = await asUser(app, ids.dave, (c) =>
    c.query("SELECT create_organization($1) AS id", ["Dave's Org"]),
  );
  const orgId = created.rows[0].id;

  const org = await asUser(app, ids.dave, (c) =>
    c.query("SELECT name, created_by FROM organizations WHERE id = $1", [orgId]),
  );
  assert.deepEqual(org.rows, [{ name: "Dave's Org", created_by: ids.dave }]);

  const membership = await asUser(app, ids.dave, (c) =>
    c.query(
      "SELECT organization_id, role, status, accepted_at FROM memberships WHERE organization_id = $1",
      [orgId],
    ),
  );
  assert.equal(membership.rows.length, 1);
  assert.equal(membership.rows[0].role, "owner");
  assert.equal(membership.rows[0].status, "active");
  assert.ok(membership.rows[0].accepted_at);

  const otherView = await asUser(app, ids.alice, (c) =>
    c.query("SELECT id FROM organizations WHERE id = $1", [orgId]),
  );
  assert.equal(otherView.rowCount, 0);
});

test("create_organization rejects missing identity or blank name", async () => {
  await assert.rejects(
    asUser(app, null, (c) => c.query("SELECT create_organization('No Identity')")),
    expectErrorCode("22023"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) => c.query("SELECT create_organization('   ')")),
    expectErrorCode("22023"),
  );
});

test("owner can invite by email; invitation grants no organization access", async () => {
  const invited = await asUser(app, ids.alice, (c) =>
    c.query("SELECT invite_member($1, $2, 'member') AS id", [ids.orgA, "bob@example.com"]),
  );
  const membershipId = invited.rows[0].id;
  assert.ok(membershipId);

  const membership = await asUser(app, ids.bob, (c) =>
    c.query("SELECT role, status, accepted_at FROM memberships WHERE id = $1", [membershipId]),
  );
  assert.deepEqual(membership.rows, [{ role: "member", status: "invited", accepted_at: null }]);

  const orgs = await asUser(app, ids.bob, (c) =>
    c.query("SELECT id FROM organizations WHERE id = $1", [ids.orgA]),
  );
  assert.equal(orgs.rowCount, 0);
});

test("only active owners can invite, and nobody can invite an owner", async () => {
  // Carol is an active admin, not an owner.
  await assert.rejects(
    asUser(app, ids.carol, (c) =>
      c.query("SELECT invite_member($1, 'dave@example.com', 'member')", [ids.orgA]),
    ),
    expectErrorCode("42501"),
  );
  // Alice is only invited to Org B.
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT invite_member($1, 'dave@example.com', 'member')", [ids.orgB]),
    ),
    expectErrorCode("42501"),
  );
  // Bob owns Org B, not Org A.
  await assert.rejects(
    asUser(app, ids.bob, (c) =>
      c.query("SELECT invite_member($1, 'dave@example.com', 'member')", [ids.orgA]),
    ),
    expectErrorCode("42501"),
  );
  // Owner cannot create another owner via invitation.
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT invite_member($1, 'dave@example.com', 'owner')", [ids.orgA]),
    ),
    expectErrorCode("22023"),
  );
});

test("invalid invitations are rejected", async () => {
  await assert.rejects(
    asUser(app, null, (c) =>
      c.query("SELECT invite_member($1, 'dave@example.com', 'member')", [ids.orgA]),
    ),
    expectErrorCode("22023"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT invite_member($1, 'nobody@example.com', 'member')", [ids.orgA]),
    ),
    expectErrorCode("22023"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT invite_member($1, 'dave@example.com', 'superadmin')", [ids.orgA]),
    ),
    expectErrorCode("22023"),
  );
  // Duplicate invitation / existing active membership violates the unique constraint.
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT invite_member($1, 'alice@example.com', 'member')", [ids.orgA]),
    ),
    expectErrorCode("23505"),
  );
});

test("accept_invitation is own-only and grants organization access exactly once", async () => {
  const invited = await asUser(app, ids.alice, (c) =>
    c.query("SELECT invite_member($1, 'dave@example.com', 'admin') AS id", [ids.orgA]),
  );
  const membershipId = invited.rows[0].id;

  // Another user cannot accept Dave's invitation.
  await assert.rejects(
    asUser(app, ids.bob, (c) => c.query("SELECT accept_invitation($1)", [membershipId])),
    expectErrorCode("22023"),
  );
  await assert.rejects(
    asUser(app, null, (c) => c.query("SELECT accept_invitation($1)", [membershipId])),
    expectErrorCode("42501"),
  );

  const before = await asUser(app, ids.dave, (c) =>
    c.query("SELECT id FROM organizations WHERE id = $1", [ids.orgA]),
  );
  assert.equal(before.rowCount, 0);

  await asUser(app, ids.dave, (c) => c.query("SELECT accept_invitation($1)", [membershipId]));

  const after = await asUser(app, ids.dave, (c) =>
    c.query("SELECT id FROM organizations WHERE id = $1", [ids.orgA]),
  );
  assert.equal(after.rowCount, 1);

  const membership = await asUser(app, ids.dave, (c) =>
    c.query("SELECT role, status, accepted_at FROM memberships WHERE id = $1", [membershipId]),
  );
  assert.equal(membership.rows[0].role, "admin");
  assert.equal(membership.rows[0].status, "active");
  assert.ok(membership.rows[0].accepted_at);

  // Replay or accepting an already-active/missing membership is rejected.
  await assert.rejects(
    asUser(app, ids.dave, (c) => c.query("SELECT accept_invitation($1)", [membershipId])),
    expectErrorCode("22023"),
  );
  const aliceMembership = await asUser(app, ids.alice, (c) =>
    c.query("SELECT id FROM memberships WHERE organization_id = $1", [ids.orgA]),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT accept_invitation($1)", [aliceMembership.rows[0].id]),
    ),
    expectErrorCode("22023"),
  );
  await assert.rejects(
    asUser(app, ids.dave, (c) =>
      c.query("SELECT accept_invitation('99999999-9999-9999-9999-999999999999')"),
    ),
    expectErrorCode("22023"),
  );
});

test("direct writes remain denied after adding write RPCs", async () => {
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("INSERT INTO organizations (name, created_by) VALUES ('Sneaky', $1)", [ids.alice]),
    ),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    asUser(app, ids.carol, (c) =>
      c.query("UPDATE memberships SET role = 'owner' WHERE organization_id = $1", [ids.orgA]),
    ),
    expectErrorCode("42501"),
  );
});

async function createOrgAs(userId, name) {
  const res = await asUser(app, userId, (c) =>
    c.query("SELECT create_organization($1) AS id", [name]),
  );
  return res.rows[0].id;
}

async function inviteAs(ownerId, orgId, email, role) {
  const res = await asUser(app, ownerId, (c) =>
    c.query("SELECT invite_member($1, $2, $3) AS id", [orgId, email, role]),
  );
  return res.rows[0].id;
}

async function auditActions(userId, orgId) {
  const rows = await asUser(app, userId, (c) =>
    c.query(
      "SELECT action FROM organization_audit_log WHERE organization_id = $1 ORDER BY created_at, id",
      [orgId],
    ),
  );
  return rows.rows.map((r) => r.action);
}

test("audit log records lifecycle events and is visible only to active members", async () => {
  const orgId = await createOrgAs(ids.alice, "Lifecycle Org");
  const inviteId = await inviteAs(ids.alice, orgId, "bob@example.com", "member");

  // Invited (not yet active) Bob cannot read the org audit log.
  assert.deepEqual(await auditActions(ids.bob, orgId), []);
  assert.deepEqual(await auditActions(ids.carol, orgId), []);
  assert.deepEqual(await auditActions(ids.alice, orgId), [
    "organization_created",
    "member_invited",
  ]);

  await asUser(app, ids.bob, (c) => c.query("SELECT accept_invitation($1)", [inviteId]));
  assert.deepEqual(await auditActions(ids.bob, orgId), [
    "organization_created",
    "member_invited",
    "invitation_accepted",
  ]);

  const rows = await asUser(app, ids.alice, (c) =>
    c.query(
      "SELECT action, actor_user_id, subject_user_id, details FROM organization_audit_log WHERE organization_id = $1 ORDER BY created_at, id",
      [orgId],
    ),
  );
  assert.deepEqual(rows.rows[0], {
    action: "organization_created",
    actor_user_id: ids.alice,
    subject_user_id: ids.alice,
    details: { name: "Lifecycle Org" },
  });
  assert.deepEqual(rows.rows[1], {
    action: "member_invited",
    actor_user_id: ids.alice,
    subject_user_id: ids.bob,
    details: { role: "member" },
  });
  assert.deepEqual(rows.rows[2], {
    action: "invitation_accepted",
    actor_user_id: ids.bob,
    subject_user_id: ids.bob,
    details: { role: "member" },
  });
});

test("audit log is append-only even for the table owner and SELECT-only for the app role", async () => {
  const orgId = await createOrgAs(ids.alice, "Append Only Org");
  const before = await admin.query("SELECT count(*)::int AS n FROM organization_audit_log WHERE organization_id = $1", [orgId]);
  assert.equal(before.rows[0].n, 1);

  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query(
        "INSERT INTO organization_audit_log (organization_id, actor_user_id, action, subject_user_id) VALUES ($1, $2, 'member_revoked', $2)",
        [orgId, ids.alice],
      ),
    ),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("UPDATE organization_audit_log SET action = 'member_revoked' WHERE organization_id = $1", [orgId]),
    ),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("DELETE FROM organization_audit_log WHERE organization_id = $1", [orgId]),
    ),
    expectErrorCode("42501"),
  );

  // Append-only trigger blocks UPDATE and DELETE even for a superuser bypassing RLS.
  await assert.rejects(
    admin.query("UPDATE organization_audit_log SET action = 'member_revoked' WHERE organization_id = $1", [orgId]),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    admin.query("DELETE FROM organization_audit_log WHERE organization_id = $1", [orgId]),
    expectErrorCode("42501"),
  );

  const after = await admin.query("SELECT action FROM organization_audit_log WHERE organization_id = $1", [orgId]);
  assert.deepEqual(after.rows, [{ action: "organization_created" }]);
});

test("change_membership_role enforces owner-only admin/member transitions and audits them", async () => {
  const orgId = await createOrgAs(ids.alice, "Role Boundaries Org");
  await inviteAs(ids.alice, orgId, "carol@example.com", "member");
  const carolMembership = (await admin.query("SELECT id FROM memberships WHERE organization_id = $1 AND user_id = $2", [orgId, ids.carol])).rows[0].id;
  await asUser(app, ids.carol, (c) => c.query("SELECT accept_invitation($1)", [carolMembership]));

  await inviteAs(ids.alice, orgId, "dave@example.com", "member");
  const daveMembership = (await admin.query("SELECT id FROM memberships WHERE organization_id = $1 AND user_id = $2", [orgId, ids.dave])).rows[0].id;
  await asUser(app, ids.dave, (c) => c.query("SELECT accept_invitation($1)", [daveMembership]));

  // Owner promotes member -> admin.
  await asUser(app, ids.alice, (c) =>
    c.query("SELECT change_membership_role($1, $2, 'admin')", [orgId, ids.carol]),
  );
  const role = await asUser(app, ids.carol, (c) =>
    c.query("SELECT role FROM memberships WHERE organization_id = $1", [orgId]),
  );
  assert.equal(role.rows[0].role, "admin");

  // Audit row records exact before/after role.
  const audit = await asUser(app, ids.alice, (c) =>
    c.query(
      "SELECT actor_user_id, subject_user_id, details FROM organization_audit_log WHERE organization_id = $1 AND action = 'member_role_changed'",
      [orgId],
    ),
  );
  assert.deepEqual(audit.rows, [
    {
      actor_user_id: ids.alice,
      subject_user_id: ids.carol,
      details: { old_role: "member", new_role: "admin" },
    },
  ]);

  // Active admin (not owner) cannot change roles.
  await assert.rejects(
    asUser(app, ids.carol, (c) =>
      c.query("SELECT change_membership_role($1, $2, 'admin')", [orgId, ids.dave]),
    ),
    expectErrorCode("42501"),
  );
  // Cannot grant owner, touch an owner membership, or no-op a role.
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT change_membership_role($1, $2, 'owner')", [orgId, ids.dave]),
    ),
    expectErrorCode("22023"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT change_membership_role($1, $2, 'member')", [orgId, ids.alice]),
    ),
    expectErrorCode("22023"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT change_membership_role($1, $2, 'admin')", [orgId, ids.carol]),
    ),
    expectErrorCode("22023"),
  );
  // Invited memberships cannot have roles changed.
  await inviteAs(ids.alice, orgId, "bob@example.com", "member");
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT change_membership_role($1, $2, 'admin')", [orgId, ids.bob]),
    ),
    expectErrorCode("22023"),
  );
  // Missing identity and nonexistent membership are rejected.
  await assert.rejects(
    asUser(app, null, (c) =>
      c.query("SELECT change_membership_role($1, $2, 'admin')", [orgId, ids.dave]),
    ),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT change_membership_role($1, $2, 'admin')", [orgId, "99999999-9999-9999-9999-999999999999"]),
    ),
    expectErrorCode("22023"),
  );

  const changes = await asUser(app, ids.alice, (c) =>
    c.query(
      "SELECT count(*)::int AS n FROM organization_audit_log WHERE organization_id = $1 AND action = 'member_role_changed'",
      [orgId],
    ),
  );
  assert.equal(changes.rows[0].n, 1, "failed role changes must not write audit rows");
});

test("revoke_membership revokes active access immediately, audits it, and blocks re-acceptance", async () => {
  const orgId = await createOrgAs(ids.alice, "Revocation Org");
  await inviteAs(ids.alice, orgId, "dave@example.com", "admin");
  const daveInvite = (await admin.query("SELECT id FROM memberships WHERE organization_id = $1 AND user_id = $2", [orgId, ids.dave])).rows[0].id;
  await asUser(app, ids.dave, (c) => c.query("SELECT accept_invitation($1)", [daveInvite]));

  // Active admin has organization access before revocation.
  const orgBefore = await asUser(app, ids.dave, (c) =>
    c.query("SELECT id FROM organizations WHERE id = $1", [orgId]),
  );
  assert.equal(orgBefore.rowCount, 1);

  // Admin (non-owner) cannot revoke, even themselves.
  await assert.rejects(
    asUser(app, ids.dave, (c) => c.query("SELECT revoke_membership($1, $2)", [orgId, ids.dave])),
    expectErrorCode("42501"),
  );

  await asUser(app, ids.alice, (c) =>
    c.query("SELECT revoke_membership($1, $2)", [orgId, ids.dave]),
  );

  // Access disappears immediately (RLS active-status check).
  const orgAfter = await asUser(app, ids.dave, (c) =>
    c.query("SELECT id FROM organizations WHERE id = $1", [orgId]),
  );
  assert.equal(orgAfter.rowCount, 0);
  assert.deepEqual(await auditActions(ids.dave, orgId), []);

  const row = await admin.query(
    "SELECT status, accepted_at IS NOT NULL AS was_accepted, revoked_at IS NOT NULL AS revoked FROM memberships WHERE organization_id = $1 AND user_id = $2",
    [orgId, ids.dave],
  );
  assert.deepEqual(row.rows, [{ status: "revoked", was_accepted: true, revoked: true }]);

  const audit = await asUser(app, ids.alice, (c) =>
    c.query(
      "SELECT actor_user_id, subject_user_id, details FROM organization_audit_log WHERE organization_id = $1 AND action = 'member_revoked'",
      [orgId],
    ),
  );
  assert.deepEqual(audit.rows, [
    {
      actor_user_id: ids.alice,
      subject_user_id: ids.dave,
      details: { previous_status: "active", role: "admin" },
    },
  ]);

  // Revoked user can be re-invited cleanly and only regains access after accepting again.
  const reinviteId = await inviteAs(ids.alice, orgId, "dave@example.com", "member");
  const orgDuringReinvite = await asUser(app, ids.dave, (c) =>
    c.query("SELECT id FROM organizations WHERE id = $1", [orgId]),
  );
  assert.equal(orgDuringReinvite.rowCount, 0);
  await asUser(app, ids.dave, (c) => c.query("SELECT accept_invitation($1)", [reinviteId]));
  const orgAfterRejoin = await asUser(app, ids.dave, (c) =>
    c.query("SELECT id FROM organizations WHERE id = $1", [orgId]),
  );
  assert.equal(orgAfterRejoin.rowCount, 1);
});

test("revoke_membership handles invitations and rejects owner/replay/invalid targets", async () => {
  const orgId = await createOrgAs(ids.alice, "Invitation Revoke Org");
  const bobInvite = await inviteAs(ids.alice, orgId, "bob@example.com", "member");

  // Revoking an invited membership records invitation_revoked.
  await asUser(app, ids.alice, (c) =>
    c.query("SELECT revoke_membership($1, $2)", [orgId, ids.bob]),
  );
  const row = await admin.query(
    "SELECT status, accepted_at, revoked_at FROM memberships WHERE organization_id = $1 AND user_id = $2",
    [orgId, ids.bob],
  );
  assert.equal(row.rows[0].status, "revoked");
  assert.equal(row.rows[0].accepted_at, null);
  assert.ok(row.rows[0].revoked_at);

  assert.deepEqual(await auditActions(ids.alice, orgId), [
    "organization_created",
    "member_invited",
    "invitation_revoked",
  ]);

  // Revoked invitation cannot be accepted, and replayed revocation fails.
  await assert.rejects(
    asUser(app, ids.bob, (c) => c.query("SELECT accept_invitation($1)", [bobInvite])),
    expectErrorCode("22023"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) => c.query("SELECT revoke_membership($1, $2)", [orgId, ids.bob])),
    expectErrorCode("22023"),
  );

  // Owners cannot be revoked (including self-revocation / last-owner lockout).
  await assert.rejects(
    asUser(app, ids.alice, (c) => c.query("SELECT revoke_membership($1, $2)", [orgId, ids.alice])),
    expectErrorCode("22023"),
  );
  // Nonexistent membership and missing identity are rejected.
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT revoke_membership($1, $2)", [orgId, "99999999-9999-9999-9999-999999999999"]),
    ),
    expectErrorCode("22023"),
  );
  await assert.rejects(
    asUser(app, null, (c) => c.query("SELECT revoke_membership($1, $2)", [orgId, ids.bob])),
    expectErrorCode("42501"),
  );

  const revokes = await asUser(app, ids.alice, (c) =>
    c.query(
      "SELECT count(*)::int AS n FROM organization_audit_log WHERE organization_id = $1 AND action IN ('invitation_revoked', 'member_revoked')",
      [orgId],
    ),
  );
  assert.equal(revokes.rows[0].n, 1, "failed revocations must not write audit rows");
});

test("list_organization_members enforces active membership without widening memberships RLS", async () => {
  const orgId = await createOrgAs(ids.alice, "Roster RLS Org");
  await inviteAs(ids.alice, orgId, "bob@example.com", "member");
  await admin.query(
    `INSERT INTO memberships (organization_id, user_id, role, status, accepted_at)
     VALUES ($1, $2, 'admin', 'active', now())`,
    [orgId, ids.carol],
  );

  // Active admin Carol sees the full roster ordered by owner, then others.
  const carolRoster = await asUser(app, ids.carol, (c) =>
    c.query("SELECT user_id, email, role, status FROM list_organization_members($1)", [orgId]),
  );
  assert.equal(carolRoster.rowCount, 3);
  assert.equal(carolRoster.rows[0].user_id, ids.alice);
  assert.equal(carolRoster.rows[0].role, "owner");
  assert.ok(carolRoster.rows.every((r) => typeof r.email === "string" && r.email.includes("@")));

  // Roster RPC does not widen table SELECT: Carol's direct membership query still sees only herself.
  const directRows = await asUser(app, ids.carol, (c) =>
    c.query("SELECT user_id FROM memberships WHERE organization_id = $1", [orgId]),
  );
  assert.deepEqual(directRows.rows, [{ user_id: ids.carol }]);

  // Invited Bob and outsider Dave get zero rows (no org existence leak).
  for (const nonActive of [ids.bob, ids.dave]) {
    const res = await asUser(app, nonActive, (c) =>
      c.query("SELECT * FROM list_organization_members($1)", [orgId]),
    );
    assert.equal(res.rowCount, 0);
  }

  // Unknown organization returns an empty set too.
  const unknown = await asUser(app, ids.alice, (c) =>
    c.query("SELECT * FROM list_organization_members($1)", [
      "99999999-9999-9999-9999-999999999999",
    ]),
  );
  assert.equal(unknown.rowCount, 0);

  // Revocation removes roster visibility immediately for Carol, not for Alice.
  await asUser(app, ids.alice, (c) => c.query("SELECT revoke_membership($1, $2)", [orgId, ids.carol]));
  const carolAfter = await asUser(app, ids.carol, (c) =>
    c.query("SELECT * FROM list_organization_members($1)", [orgId]),
  );
  assert.equal(carolAfter.rowCount, 0);

  const aliceSeesRevoked = await asUser(app, ids.alice, (c) =>
    c.query("SELECT status FROM list_organization_members($1) WHERE user_id = $2", [orgId, ids.carol]),
  );
  assert.deepEqual(aliceSeesRevoked.rows, [{ status: "revoked" }]);

  // Missing transaction identity fails closed with 42501.
  await assert.rejects(
    asUser(app, null, (c) => c.query("SELECT * FROM list_organization_members($1)", [orgId])),
    expectErrorCode("42501"),
  );
});

async function acceptAs(userId, membershipId) {
  await asUser(app, userId, (c) => c.query("SELECT accept_invitation($1)", [membershipId]));
}

test("transfer_ownership atomically moves ownership to an active member and demotes previous owner to admin", async () => {
  const orgId = await createOrgAs(ids.alice, "Transfer Happy Org");
  await acceptAs(ids.bob, await inviteAs(ids.alice, orgId, "bob@example.com", "member"));
  await acceptAs(ids.carol, await inviteAs(ids.alice, orgId, "carol@example.com", "admin"));

  const originalAccepted = (
    await admin.query(
      "SELECT accepted_at FROM memberships WHERE organization_id = $1 AND user_id = $2",
      [orgId, ids.alice],
    )
  ).rows[0].accepted_at;

  await asUser(app, ids.alice, (c) =>
    c.query("SELECT transfer_ownership($1, $2)", [orgId, ids.bob]),
  );

  const memberships = await admin.query(
    "SELECT user_id, role, status, accepted_at, revoked_at FROM memberships WHERE organization_id = $1 ORDER BY user_id",
    [orgId],
  );
  const byUser = new Map(memberships.rows.map((m) => [m.user_id, m]));
  assert.equal(byUser.get(ids.alice).role, "admin");
  assert.equal(byUser.get(ids.alice).status, "active");
  assert.equal(byUser.get(ids.bob).role, "owner");
  assert.equal(byUser.get(ids.bob).status, "active");
  assert.equal(byUser.get(ids.carol).role, "admin");
  assert.equal(String(byUser.get(ids.alice).accepted_at), String(originalAccepted));

  const activeOwnerCount = await admin.query(
    "SELECT count(*)::int AS n FROM memberships WHERE organization_id = $1 AND role = 'owner' AND status = 'active'",
    [orgId],
  );
  assert.equal(activeOwnerCount.rows[0].n, 1);

  const transferAudit = await admin.query(
    "SELECT actor_user_id, subject_user_id, action, details FROM organization_audit_log WHERE organization_id = $1 AND action = 'ownership_transferred'",
    [orgId],
  );
  assert.deepEqual(transferAudit.rows, [
    {
      actor_user_id: ids.alice,
      subject_user_id: ids.bob,
      action: "ownership_transferred",
      details: { previous_owner_new_role: "admin" },
    },
  ]);

  // Former owner Alice stays an active member with read access, but loses every owner-only power.
  const aliceOrg = await asUser(app, ids.alice, (c) =>
    c.query("SELECT id FROM organizations WHERE id = $1", [orgId]),
  );
  assert.equal(aliceOrg.rowCount, 1);
  const aliceRoster = await asUser(app, ids.alice, (c) =>
    c.query("SELECT * FROM list_organization_members($1)", [orgId]),
  );
  assert.equal(aliceRoster.rowCount, 3);
  assert.ok((await auditActions(ids.alice, orgId)).includes("ownership_transferred"));

  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT invite_member($1, $2, $3)", [orgId, "dave@example.com", "member"]),
    ),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT change_membership_role($1, $2, $3)", [orgId, ids.carol, "member"]),
    ),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT revoke_membership($1, $2)", [orgId, ids.carol]),
    ),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) =>
      c.query("SELECT transfer_ownership($1, $2)", [orgId, ids.carol]),
    ),
    expectErrorCode("42501"),
  );

  // New owner Bob immediately holds owner powers, and can transfer ownership back.
  await asUser(app, ids.bob, (c) =>
    c.query("SELECT change_membership_role($1, $2, $3)", [orgId, ids.carol, "member"]),
  );
  await asUser(app, ids.bob, (c) =>
    c.query("SELECT transfer_ownership($1, $2)", [orgId, ids.alice]),
  );
  const afterReturn = await admin.query(
    "SELECT user_id, role, accepted_at FROM memberships WHERE organization_id = $1 AND user_id IN ($2, $3) ORDER BY user_id",
    [orgId, ids.alice, ids.bob],
  );
  assert.deepEqual(
    afterReturn.rows.map((r) => [r.user_id, r.role]),
    [
      [ids.alice, "owner"],
      [ids.bob, "admin"],
    ],
  );
  assert.equal(String(afterReturn.rows[0].accepted_at), String(originalAccepted));
});

test("transfer_ownership rejects unauthorized actors and invalid targets without side effects", async () => {
  const orgId = await createOrgAs(ids.alice, "Transfer Boundary Org");
  await acceptAs(ids.bob, await inviteAs(ids.alice, orgId, "bob@example.com", "member"));
  await inviteAs(ids.alice, orgId, "carol@example.com", "member"); // stays invited

  const unknownOrg = "99999999-9999-9999-9999-999999999999";

  // Non-owners (member, invited, outsider), missing identity, and nonexistent org for non-owner.
  await assert.rejects(
    asUser(app, ids.bob, (c) => c.query("SELECT transfer_ownership($1, $2)", [orgId, ids.alice])),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    asUser(app, ids.carol, (c) => c.query("SELECT transfer_ownership($1, $2)", [orgId, ids.alice])),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    asUser(app, ids.dave, (c) => c.query("SELECT transfer_ownership($1, $2)", [orgId, ids.alice])),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    asUser(app, null, (c) => c.query("SELECT transfer_ownership($1, $2)", [orgId, ids.bob])),
    expectErrorCode("42501"),
  );
  await assert.rejects(
    asUser(app, ids.dave, (c) =>
      c.query("SELECT transfer_ownership($1, $2)", [unknownOrg, ids.bob]),
    ),
    expectErrorCode("42501"),
  );

  // Owner targeting self, invited member, outsider, nonexistent user -> 22023.
  for (const target of [ids.alice, ids.carol, ids.dave, unknownOrg]) {
    await assert.rejects(
      asUser(app, ids.alice, (c) => c.query("SELECT transfer_ownership($1, $2)", [orgId, target])),
      expectErrorCode("22023"),
    );
  }

  // Revoke Carol's invitation; revoked targets are also rejected.
  await asUser(app, ids.alice, (c) =>
    c.query("SELECT revoke_membership($1, $2)", [orgId, ids.carol]),
  );
  await assert.rejects(
    asUser(app, ids.alice, (c) => c.query("SELECT transfer_ownership($1, $2)", [orgId, ids.carol])),
    expectErrorCode("22023"),
  );

  const roles = await admin.query(
    "SELECT user_id, role, status FROM memberships WHERE organization_id = $1 AND (role = 'owner' OR user_id = $2) ORDER BY user_id",
    [orgId, ids.bob],
  );
  assert.deepEqual(roles.rows, [
    { user_id: ids.alice, role: "owner", status: "active" },
    { user_id: ids.bob, role: "member", status: "active" },
  ]);

  const failedAudits = await admin.query(
    "SELECT count(*)::int AS n FROM organization_audit_log WHERE organization_id = $1 AND action = 'ownership_transferred'",
    [orgId],
  );
  assert.equal(failedAudits.rows[0].n, 0, "failed transfers must not write audit rows");
});

test("concurrent transfer_ownership calls serialize to one winner and roll back losers cleanly", async () => {
  const appUrl =
    process.env.APP_DATABASE_URL ?? "postgres://relaydesk_app:relaydesk_app@127.0.0.1:5433/relaydesk";

  for (let round = 0; round < 3; round += 1) {
    const orgId = await createOrgAs(ids.alice, `Concurrent Transfer Org ${round}`);
    await acceptAs(ids.bob, await inviteAs(ids.alice, orgId, "bob@example.com", "member"));
    await acceptAs(ids.carol, await inviteAs(ids.alice, orgId, "carol@example.com", "member"));

    const clients = [new Client({ connectionString: appUrl }), new Client({ connectionString: appUrl })];
    await Promise.all(clients.map((c) => c.connect()));

    async function tryTransferOn(client, targetId) {
      await client.query("BEGIN");
      try {
        await client.query("SELECT set_config('app.current_user', $1, true)", [ids.alice]);
        await client.query("SELECT transfer_ownership($1, $2)", [orgId, targetId]);
        await client.query("COMMIT");
        return { ok: true, targetId };
      } catch (err) {
        await client.query("ROLLBACK");
        return { ok: false, targetId, code: err.code };
      }
    }

    try {
      const results = await Promise.all([
        tryTransferOn(clients[0], ids.bob),
        tryTransferOn(clients[1], ids.carol),
      ]);
      const winners = results.filter((r) => r.ok);
      const losers = results.filter((r) => !r.ok);
      assert.equal(winners.length, 1, JSON.stringify(results));
      assert.equal(losers.length, 1);
      assert.equal(losers[0].code, "42501", "losing transfer must see actor is no longer owner");

      const winner = winners[0].targetId;
      const loserTarget = winner === ids.bob ? ids.carol : ids.bob;

      const state = await admin.query(
        "SELECT user_id, role, status FROM memberships WHERE organization_id = $1 ORDER BY user_id",
        [orgId],
      );
      const byUser = new Map(state.rows.map((m) => [m.user_id, m]));
      assert.equal(byUser.get(ids.alice).role, "admin");
      assert.equal(byUser.get(winner).role, "owner");
      assert.equal(byUser.get(loserTarget).role, "member", "loser target must be untouched");
      assert.equal([...byUser.values()].filter((m) => m.role === "owner").length, 1);

      const audits = await admin.query(
        "SELECT actor_user_id, subject_user_id FROM organization_audit_log WHERE organization_id = $1 AND action = 'ownership_transferred'",
        [orgId],
      );
      assert.deepEqual(audits.rows, [{ actor_user_id: ids.alice, subject_user_id: winner }]);
    } finally {
      await Promise.all(clients.map((c) => c.end()));
    }
  }
});

test("database enforces at most one active owner even for privileged SQL writes and revokes PUBLIC EXECUTE", async () => {
  const orgId = await createOrgAs(ids.alice, "Single Owner Index Org");
  await admin.query(
    `INSERT INTO memberships (organization_id, user_id, role, status, accepted_at)
     VALUES ($1, $2, 'member', 'active', now())`,
    [orgId, ids.bob],
  );

  await assert.rejects(
    admin.query("UPDATE memberships SET role = 'owner' WHERE organization_id = $1 AND user_id = $2", [
      orgId,
      ids.bob,
    ]),
    expectErrorCode("23505"),
  );

  const priv = await admin.query(
    "SELECT has_function_privilege('public', 'transfer_ownership(uuid, uuid)', 'EXECUTE') AS public_exec",
  );
  assert.equal(priv.rows[0].public_exec, false);
});
