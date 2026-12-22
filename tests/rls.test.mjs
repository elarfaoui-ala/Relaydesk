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

  await admin.query("DELETE FROM memberships");
  await admin.query("DELETE FROM organizations");
  await admin.query("DELETE FROM users");

  await admin.query(
    `INSERT INTO users (id, email, full_name) VALUES
      ($1, 'alice@example.com', 'Alice'),
      ($2, 'bob@example.com', 'Bob')`,
    [ids.alice, ids.bob],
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
      ($2, $4, 'owner', 'active', now()),
      ($2, $3, 'member', 'invited', NULL)`,
    [ids.orgA, ids.orgB, ids.alice, ids.bob],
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
  for (const table of ["users", "organizations", "memberships"]) {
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
