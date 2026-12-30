import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import pg from "pg";

import { signHs256Token } from "../src/auth.js";
import { withUserTransaction } from "../src/db.js";
import { createApiServer } from "../src/server.js";

const { Pool } = pg;

const JWT_SECRET = "relaydesk-api-integration-test-secret-32b";
const WRONG_SECRET = "relaydesk-api-wrong-secret-at-least-32-bytes";
const AUDIENCE = "relaydesk-api";

const people = {
  anna: { id: "10101010-1010-1010-1010-101010101010", email: "api-anna@example.com", name: "Api Anna" },
  ben: { id: "20202020-2020-2020-2020-202020202020", email: "api-ben@example.com", name: "Api Ben" },
  cara: { id: "30303030-3030-3030-3030-303030303030", email: "api-cara@example.com", name: "Api Cara" },
};
const unprovisionedId = "40404040-4040-4040-4040-404040404040";

const adminPool = new Pool({
  connectionString:
    process.env.ADMIN_DATABASE_URL ?? "postgres://postgres:postgres@127.0.0.1:5433/relaydesk",
});
const appPool = new Pool({
  connectionString:
    process.env.APP_DATABASE_URL ?? "postgres://relaydesk_app:relaydesk_app@127.0.0.1:5433/relaydesk",
  max: 5,
});

let baseUrl;
let devBaseUrl;
let defaultServer;
let devServer;

function tokenFor(userId, { secret = JWT_SECRET, audience = AUDIENCE } = {}) {
  return signHs256Token({ subject: userId, secret, audience }).token;
}

function customToken(header, claims, secret = JWT_SECRET) {
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const sig = createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url");
  return `${h}.${p}.${sig}`;
}

async function api(path, { base = baseUrl, token, method = "GET", body, headers = {} } = {}) {
  const reqHeaders = { ...headers };
  if (token) reqHeaders.authorization = `Bearer ${token}`;
  let payload;
  if (body !== undefined) {
    reqHeaders["content-type"] = "application/json";
    payload = typeof body === "string" ? body : JSON.stringify(body);
  }
  const res = await fetch(`${base}${path}`, { method, headers: reqHeaders, body: payload });
  const text = await res.text();
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    // keep text for diagnostics
  }
  return { status: res.status, headers: res.headers, text, body: parsed };
}

async function listen(server) {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${server.address().port}`;
}

async function closeServer(server) {
  const closed = new Promise((resolve) => server.close(resolve));
  server.closeAllConnections();
  await closed;
}

async function createOrgAs(userId, name) {
  const res = await api("/api/organizations", {
    token: tokenFor(userId),
    method: "POST",
    body: { name },
  });
  assert.equal(res.status, 201, res.text);
  return res.body.organization_id;
}

async function inviteAs(userId, orgId, email, role) {
  return api(`/api/organizations/${orgId}/invitations`, {
    token: tokenFor(userId),
    method: "POST",
    body: { email, role },
  });
}

async function acceptAs(userId, membershipId) {
  return api(`/api/invitations/${membershipId}/accept`, {
    token: tokenFor(userId),
    method: "POST",
  });
}

test.before(async () => {
  await adminPool.query(
    `INSERT INTO users (id, email, full_name) VALUES
      ($1, $4, $7), ($2, $5, $8), ($3, $6, $9)
     ON CONFLICT (id) DO NOTHING`,
    [
      people.anna.id,
      people.ben.id,
      people.cara.id,
      people.anna.email,
      people.ben.email,
      people.cara.email,
      people.anna.name,
      people.ben.name,
      people.cara.name,
    ],
  );

  defaultServer = createApiServer({
    pool: appPool,
    jwtSecret: JWT_SECRET,
    devAuth: false,
    logger: () => {},
  });
  devServer = createApiServer({
    pool: appPool,
    jwtSecret: JWT_SECRET,
    devAuth: true,
    logger: () => {},
  });
  baseUrl = await listen(defaultServer);
  devBaseUrl = await listen(devServer);
});

test.after(async () => {
  await closeServer(defaultServer);
  await closeServer(devServer);
  await appPool.end();
  await adminPool.end();
});

test("healthz is public and protected routes reject missing or invalid bearer tokens", async () => {
  const health = await api("/healthz");
  assert.equal(health.status, 200);
  assert.deepEqual(health.body, { status: "ok" });

  const now = Math.floor(Date.now() / 1000);
  const badTokens = [
    undefined,
    "not-a-jwt",
    tokenFor(people.anna.id, { secret: WRONG_SECRET }),
    tokenFor(people.anna.id, { audience: "some-other-service" }),
    customToken({ alg: "none" }, { sub: people.anna.id, aud: AUDIENCE, exp: now + 3600 }, ""),
    customToken({ alg: "HS256" }, { sub: people.anna.id, aud: AUDIENCE, exp: now - 10 }),
    customToken({ alg: "HS256" }, { sub: "not-a-uuid", aud: AUDIENCE, exp: now + 3600 }),
    customToken({ alg: "HS256" }, { sub: "' OR '1'='1", aud: AUDIENCE, exp: now + 3600 }),
  ];

  for (const token of badTokens) {
    const me = await api("/api/me", { token });
    assert.equal(me.status, 401, me.text);
    assert.deepEqual(me.body, { error: "unauthorized" });
    assert.equal(me.headers.get("www-authenticate"), "Bearer");

    const create = await api("/api/organizations", { token, method: "POST", body: { name: "Nope" } });
    assert.equal(create.status, 401);
  }
});

test("unprovisioned token subject sees empty RLS results and cannot create an organization", async () => {
  const token = tokenFor(unprovisionedId);

  const me = await api("/api/me", { token });
  assert.equal(me.status, 200);
  assert.deepEqual(me.body, { user: null, memberships: [], organizations: [] });

  const create = await api("/api/organizations", { token, method: "POST", body: { name: "Ghost Org" } });
  assert.equal(create.status, 422);
  assert.deepEqual(create.body, { error: "unprocessable_entity" });
});

test("identity comes only from the token; spoofed headers, query params, and body fields are ignored", async () => {
  const orgId = await createOrgAs(people.anna.id, "Spoof Test Org");

  // Ben is not an owner of orgId. Spoofing Anna's identity in headers, query, and body must not help.
  const spoofed = await api(
    `/api/organizations/${orgId}/invitations?app.current_user=${people.anna.id}`,
    {
      token: tokenFor(people.ben.id),
      method: "POST",
      body: {
        email: people.cara.email,
        role: "member",
        actor_user_id: people.anna.id,
        user_id: people.anna.id,
        "app.current_user": people.anna.id,
      },
      headers: {
        "x-user-id": people.anna.id,
        "x-current-user": people.anna.id,
        "x-app-current-user": people.anna.id,
        "x-forwarded-user": people.anna.id,
      },
    },
  );
  assert.equal(spoofed.status, 403);
  assert.deepEqual(spoofed.body, { error: "forbidden" });

  const count = await adminPool.query(
    "SELECT count(*)::int AS n FROM memberships WHERE organization_id = $1 AND user_id = $2",
    [orgId, people.cara.id],
  );
  assert.equal(count.rows[0].n, 0, "spoofed invite must not create a membership");

  // Legitimate invite records Anna (token subject) as actor, ignoring spoofed actor fields.
  const legit = await api(`/api/organizations/${orgId}/invitations`, {
    token: tokenFor(people.anna.id),
    method: "POST",
    body: { email: people.cara.email, role: "member", actor_user_id: people.ben.id },
    headers: { "x-user-id": people.ben.id },
  });
  assert.equal(legit.status, 201);

  const audit = await adminPool.query(
    "SELECT actor_user_id, subject_user_id FROM organization_audit_log WHERE organization_id = $1 AND action = 'member_invited'",
    [orgId],
  );
  assert.deepEqual(audit.rows, [{ actor_user_id: people.anna.id, subject_user_id: people.cara.id }]);
});

test("full invite and acceptance lifecycle over HTTP respects RLS at every step", async () => {
  const orgId = await createOrgAs(people.anna.id, "HTTP Lifecycle Org");

  const benBefore = await api("/api/me", { token: tokenFor(people.ben.id) });
  assert.equal(benBefore.status, 200);
  assert.equal(benBefore.body.user.id, people.ben.id);
  assert.ok(benBefore.body.memberships.every((m) => m.organization_id !== orgId));

  const auditBefore = await api(`/api/organizations/${orgId}/audit`, {
    token: tokenFor(people.ben.id),
  });
  assert.equal(auditBefore.status, 200);
  assert.deepEqual(auditBefore.body, { events: [] });

  const invited = await inviteAs(people.anna.id, orgId, people.ben.email, "member");
  assert.equal(invited.status, 201);
  const membershipId = invited.body.membership_id;

  // Invited Ben sees the invitation in /api/me but no audit events.
  const benInvited = await api("/api/me", { token: tokenFor(people.ben.id) });
  assert.equal(
    benInvited.body.memberships.filter((m) => m.organization_id === orgId).length,
    1,
  );
  const benInvitedMembership = benInvited.body.memberships.find(
    (m) => m.organization_id === orgId,
  );
  assert.equal(benInvitedMembership.status, "invited");
  assert.equal(benInvitedMembership.role, "member");

  const auditInvited = await api(`/api/organizations/${orgId}/audit`, {
    token: tokenFor(people.ben.id),
  });
  assert.deepEqual(auditInvited.body, { events: [] });

  // Another user cannot accept Ben's invitation.
  const wrongAccept = await acceptAs(people.cara.id, membershipId);
  assert.equal(wrongAccept.status, 400);
  assert.deepEqual(wrongAccept.body, { error: "invalid_request" });

  // Ben accepts and immediately gains organization and audit visibility.
  const accepted = await acceptAs(people.ben.id, membershipId);
  assert.equal(accepted.status, 200);
  assert.deepEqual(accepted.body, { status: "accepted" });

  const benAfter = await api("/api/me", { token: tokenFor(people.ben.id) });
  assert.ok(
    benAfter.body.memberships.some(
      (m) => m.organization_id === orgId && m.status === "active",
    ),
  );

  const auditAfter = await api(`/api/organizations/${orgId}/audit`, {
    token: tokenFor(people.ben.id),
  });
  assert.equal(auditAfter.status, 200);
  assert.deepEqual(
    auditAfter.body.events.map((e) => [e.action, e.actor_user_id]),
    [
      ["organization_created", people.anna.id],
      ["member_invited", people.anna.id],
      ["invitation_accepted", people.ben.id],
    ],
  );

  // Outsider still cannot see the audit log.
  const caraAudit = await api(`/api/organizations/${orgId}/audit`, {
    token: tokenFor(people.cara.id),
  });
  assert.deepEqual(caraAudit.body, { events: [] });
});

test("role changes and revocation over HTTP enforce owner-only boundaries and cut access immediately", async () => {
  const orgId = await createOrgAs(people.anna.id, "HTTP Role Org");

  const benInvite = await inviteAs(people.anna.id, orgId, people.ben.email, "member");
  await acceptAs(people.ben.id, benInvite.body.membership_id);
  const caraInvite = await inviteAs(people.anna.id, orgId, people.cara.email, "member");
  await acceptAs(people.cara.id, caraInvite.body.membership_id);

  // Member cannot promote themselves.
  const selfPromote = await api(`/api/organizations/${orgId}/members/${people.ben.id}`, {
    token: tokenFor(people.ben.id),
    method: "PATCH",
    body: { role: "admin" },
  });
  assert.equal(selfPromote.status, 403);

  // Owner promotes Ben to admin; admin still cannot invite or change roles.
  const promote = await api(`/api/organizations/${orgId}/members/${people.ben.id}`, {
    token: tokenFor(people.anna.id),
    method: "PATCH",
    body: { role: "admin" },
  });
  assert.equal(promote.status, 200);
  assert.equal(promote.body.role, "admin");

  const adminInviteAttempt = await inviteAs(people.ben.id, orgId, people.cara.email, "member");
  assert.equal(adminInviteAttempt.status, 403);
  const adminRoleAttempt = await api(`/api/organizations/${orgId}/members/${people.cara.id}`, {
    token: tokenFor(people.ben.id),
    method: "PATCH",
    body: { role: "admin" },
  });
  assert.equal(adminRoleAttempt.status, 403);

  // Owner cannot assign owner role.
  const ownerAssign = await api(`/api/organizations/${orgId}/members/${people.ben.id}`, {
    token: tokenFor(people.anna.id),
    method: "PATCH",
    body: { role: "owner" },
  });
  assert.equal(ownerAssign.status, 400);

  // Owner revokes Ben's admin membership; audit and org access vanish immediately.
  const revoke = await api(`/api/organizations/${orgId}/members/${people.ben.id}`, {
    token: tokenFor(people.anna.id),
    method: "DELETE",
  });
  assert.equal(revoke.status, 200);
  assert.equal(revoke.body.status, "revoked");

  const benMe = await api("/api/me", { token: tokenFor(people.ben.id) });
  const benRow = benMe.body.memberships.find((m) => m.organization_id === orgId);
  assert.equal(benRow.status, "revoked");

  const benAudit = await api(`/api/organizations/${orgId}/audit`, {
    token: tokenFor(people.ben.id),
  });
  assert.deepEqual(benAudit.body, { events: [] });

  // Revocation blocks replay of the old invitation acceptance.
  const replayAccept = await acceptAs(people.ben.id, benInvite.body.membership_id);
  assert.equal(replayAccept.status, 400);
});

test("input validation, conflicts, 404, and payload limits map to stable HTTP errors without SQL leakage", async () => {
  const token = tokenFor(people.anna.id);

  assert.deepEqual(
    (await api("/api/organizations", { token, method: "POST", body: "{not-json" })).body,
    { error: "invalid_request" },
  );
  assert.equal(
    (await api("/api/organizations", { token, method: "POST", body: [1, 2, 3] })).status,
    400,
  );
  assert.equal(
    (await api("/api/organizations", { token, method: "POST", body: { name: "   " } })).status,
    400,
  );
  assert.equal(
    (await api("/api/organizations/not-a-uuid/audit", { token })).status,
    400,
  );
  assert.equal(
    (await api("/api/invitations/not-a-uuid/accept", { token, method: "POST" })).status,
    400,
  );
  assert.equal((await api("/api/nope", { token })).status, 404);

  const huge = "x".repeat(20 * 1024);
  const tooLarge = await api("/api/organizations", { token, method: "POST", body: { name: huge } });
  assert.equal(tooLarge.status, 413);
  assert.deepEqual(tooLarge.body, { error: "payload_too_large" });

  const orgId = await createOrgAs(people.anna.id, "Duplicate Invite Org");
  const first = await inviteAs(people.anna.id, orgId, people.cara.email, "member");
  assert.equal(first.status, 201);
  const duplicate = await inviteAs(people.anna.id, orgId, people.cara.email, "member");
  assert.equal(duplicate.status, 409);
  assert.deepEqual(duplicate.body, { error: "conflict" });

  const badRole = await inviteAs(people.anna.id, orgId, people.ben.email, "owner");
  assert.equal(badRole.status, 400);
});

test("unexpected database errors return 500 without leaking SQL details", async () => {
  const fakePool = {
    async connect() {
      return {
        async query(sql) {
          if (sql === "BEGIN") return { rows: [] };
          const err = new Error('relation "internal_secret_table" does not exist');
          err.code = "42P01";
          throw err;
        },
        release() {},
      };
    },
  };
  const server = createApiServer({
    pool: fakePool,
    jwtSecret: JWT_SECRET,
    logger: () => {},
  });
  const url = await listen(server);
  try {
    const res = await api("/api/me", { base: url, token: tokenFor(people.anna.id) });
    assert.equal(res.status, 500);
    assert.deepEqual(res.body, { error: "internal_error" });
    assert.ok(!res.text.includes("internal_secret_table"));
  } finally {
    await closeServer(server);
  }
});

test("concurrent requests across pooled connections never leak app.current_user between users", async () => {
  const orgA = await createOrgAs(people.anna.id, "Pool Isolation Anna");
  const orgB = await createOrgAs(people.cara.id, "Pool Isolation Cara");

  await Promise.all(
    Array.from({ length: 40 }, async (_, i) => {
      const isAnna = i % 2 === 0;
      const expectedId = isAnna ? people.anna.id : people.cara.id;
      const expectedOrg = isAnna ? orgA : orgB;
      const otherOrg = isAnna ? orgB : orgA;
      const res = await api("/api/me", { token: tokenFor(expectedId) });
      assert.equal(res.status, 200);
      assert.equal(res.body.user.id, expectedId);
      const orgIds = res.body.memberships
        .filter((m) => m.status === "active")
        .map((m) => m.organization_id);
      assert.ok(orgIds.includes(expectedOrg));
      assert.ok(!orgIds.includes(otherOrg));
    }),
  );

  // Outside any transaction, borrowed connections carry no identity setting.
  const after = await appPool.query("SELECT current_setting('app.current_user', true) AS u");
  assert.ok(after.rows[0].u === "" || after.rows[0].u === null);
});

test("withUserTransaction rolls back partial work on error", async () => {
  const marker = `Rollback Marker ${Date.now()}`;
  await assert.rejects(
    withUserTransaction(appPool, people.anna.id, async (c) => {
      await c.query("SELECT create_organization($1)", [marker]);
      throw new Error("force rollback");
    }),
    /force rollback/,
  );

  const check = await adminPool.query("SELECT count(*)::int AS n FROM organizations WHERE name = $1", [marker]);
  assert.equal(check.rows[0].n, 0);
});

test("development token endpoint is disabled by default and works only when explicitly enabled", async () => {
  // Auth runs before routing, so an unauthenticated probe gets the same 401 as
  // any other route; an authenticated caller gets 404 when dev auth is disabled.
  const disabledProbe = await api(`/api/dev/token?sub=${people.anna.id}`);
  assert.equal(disabledProbe.status, 401);
  const disabled = await api(`/api/dev/token?sub=${people.anna.id}`, {
    token: tokenFor(people.anna.id),
  });
  assert.equal(disabled.status, 404);

  const minted = await api(`/api/dev/token?sub=${people.anna.id}`, { base: devBaseUrl });
  assert.equal(minted.status, 200);
  assert.ok(minted.body.token);
  assert.ok(Date.parse(minted.body.expires_at) > Date.now());

  const me = await api("/api/me", { token: minted.body.token });
  assert.equal(me.status, 200);
  assert.equal(me.body.user.id, people.anna.id);

  const badSub = await api("/api/dev/token?sub=not-a-uuid", { base: devBaseUrl });
  assert.equal(badSub.status, 400);
});

test("web shell is public, CSP-hardened, and restricted to an exact file allowlist", async () => {
  const home = await api("/");
  assert.equal(home.status, 200);
  assert.match(home.headers.get("content-type") ?? "", /^text\/html/);
  const csp = home.headers.get("content-security-policy") ?? "";
  for (const directive of [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
  ]) {
    assert.ok(csp.includes(directive), `CSP missing ${directive}: ${csp}`);
  }
  assert.ok(!csp.includes("unsafe-inline"), "CSP must not allow inline scripts/styles");
  assert.ok(!csp.includes("unsafe-eval"), "CSP must not allow eval");
  assert.equal(home.headers.get("x-content-type-options"), "nosniff");
  assert.equal(home.headers.get("referrer-policy"), "no-referrer");
  assert.equal(home.headers.get("cache-control"), "no-store");

  assert.ok(home.text.includes('<script type="module" src="/app.js"></script>'));
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/.test(home.text), "no inline script blocks allowed");
  assert.ok(!home.text.includes("style="), "no inline style attributes allowed");
  assert.ok(!/\son[a-z]+=/.test(home.text), "no inline event handler attributes allowed");

  const assets = [
    ["/index.html", /^text\/html/],
    ["/app.js", /^text\/javascript/],
    ["/view-model.js", /^text\/javascript/],
    ["/styles.css", /^text\/css/],
    ["/favicon.svg", /^image\/svg\+xml/],
  ];
  for (const [path, typeRe] of assets) {
    const res = await api(path);
    assert.equal(res.status, 200, `${path}: ${res.status}`);
    assert.match(res.headers.get("content-type") ?? "", typeRe);
    assert.ok(res.headers.get("content-security-policy")?.includes("default-src 'none'"));
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  }

  const head = await fetch(`${baseUrl}/`, { method: "HEAD" });
  assert.equal(head.status, 200);
  assert.equal(await head.text(), "");

  // Non-allowlisted files and traversal attempts are never read from disk.
  for (const path of [
    "/package.json",
    "/src/server.js",
    "/sql/001_init.sql",
    "/..%2f..%2fpackage.json",
    "/%2e%2e/%2e%2e/package.json",
    "/favicon.ico",
  ]) {
    const res = await api(path, { token: tokenFor(people.anna.id) });
    assert.equal(res.status, 404, `${path} must not be served: got ${res.status}`);
  }

  const postToStatic = await api("/", { method: "POST", body: {} });
  assert.equal(postToStatic.status, 401, "non-GET static requests hit the auth gate");

  const cfgOff = await api("/api/public-config");
  assert.equal(cfgOff.status, 200);
  assert.deepEqual(cfgOff.body, { devAuthEnabled: false });
  const cfgOn = await api("/api/public-config", { base: devBaseUrl });
  assert.equal(cfgOn.status, 200);
  assert.deepEqual(cfgOn.body, { devAuthEnabled: true });
});

test("/api/me organizations and roster endpoint expose only active-member visibility", async () => {
  const orgId = await createOrgAs(people.anna.id, "Roster Boundary Org");

  const annaMe = await api("/api/me", { token: tokenFor(people.anna.id) });
  assert.ok(annaMe.body.organizations.some((o) => o.id === orgId && o.name === "Roster Boundary Org"));

  const benInvite = await inviteAs(people.anna.id, orgId, people.ben.email, "member");
  const membershipId = benInvite.body.membership_id;

  // Invited (not yet active) Ben sees his own membership with its id, not the org or roster.
  const benInvitedMe = await api("/api/me", { token: tokenFor(people.ben.id) });
  assert.ok(benInvitedMe.body.organizations.every((o) => o.id !== orgId));
  const benInv = benInvitedMe.body.memberships.find((m) => m.organization_id === orgId);
  assert.equal(benInv.id, membershipId);
  assert.equal(benInv.status, "invited");

  const benInvitedRoster = await api(`/api/organizations/${orgId}/members`, {
    token: tokenFor(people.ben.id),
  });
  assert.equal(benInvitedRoster.status, 200);
  assert.deepEqual(benInvitedRoster.body, { members: [] });

  // Outsider also gets an empty roster and no org visibility (no existence leak).
  const caraRoster = await api(`/api/organizations/${orgId}/members`, {
    token: tokenFor(people.cara.id),
  });
  assert.deepEqual(caraRoster.body, { members: [] });
  const caraMe = await api("/api/me", { token: tokenFor(people.cara.id) });
  assert.ok(caraMe.body.organizations.every((o) => o.id !== orgId));

  // After acceptance, Ben sees the organization and full roster (including invited rows).
  await inviteAs(people.anna.id, orgId, people.cara.email, "admin");
  assert.equal((await acceptAs(people.ben.id, membershipId)).status, 200);

  const benActiveMe = await api("/api/me", { token: tokenFor(people.ben.id) });
  assert.ok(benActiveMe.body.organizations.some((o) => o.id === orgId));

  const benRoster = await api(`/api/organizations/${orgId}/members`, {
    token: tokenFor(people.ben.id),
  });
  assert.equal(benRoster.status, 200);
  assert.equal(benRoster.body.members.length, 3);
  const rolesByEmail = Object.fromEntries(
    benRoster.body.members.map((m) => [m.email, [m.role, m.status]]),
  );
  assert.deepEqual(rolesByEmail[people.anna.email], ["owner", "active"]);
  assert.deepEqual(rolesByEmail[people.ben.email], ["member", "active"]);
  assert.deepEqual(rolesByEmail[people.cara.email], ["admin", "invited"]);

  // Revocation cuts roster and org visibility immediately, while owner still sees revoked row.
  assert.equal(
    (
      await api(`/api/organizations/${orgId}/members/${people.ben.id}`, {
        token: tokenFor(people.anna.id),
        method: "DELETE",
      })
    ).status,
    200,
  );

  const benRevokedRoster = await api(`/api/organizations/${orgId}/members`, {
    token: tokenFor(people.ben.id),
  });
  assert.deepEqual(benRevokedRoster.body, { members: [] });
  const benRevokedMe = await api("/api/me", { token: tokenFor(people.ben.id) });
  assert.ok(benRevokedMe.body.organizations.every((o) => o.id !== orgId));

  const annaRoster = await api(`/api/organizations/${orgId}/members`, {
    token: tokenFor(people.anna.id),
  });
  const benInAnnaRoster = annaRoster.body.members.find((m) => m.email === people.ben.email);
  assert.equal(benInAnnaRoster.status, "revoked");

  assert.equal(
    (await api("/api/organizations/not-a-uuid/members", { token: tokenFor(people.anna.id) })).status,
    400,
  );
  assert.equal((await api(`/api/organizations/${orgId}/members`)).status, 401);
});

test("ownership transfer over HTTP switches owner powers atomically and enforces target rules", async () => {
  const orgId = await createOrgAs(people.anna.id, "HTTP Ownership Transfer Org");
  const benInvite = await inviteAs(people.anna.id, orgId, people.ben.email, "member");
  await acceptAs(people.ben.id, benInvite.body.membership_id);
  await inviteAs(people.anna.id, orgId, people.cara.email, "admin"); // Cara stays invited

  const url = (org, target) =>
    `/api/organizations/${org}/members/${target}/transfer-ownership`;

  assert.equal(
    (await api(url(orgId, people.ben.id), { method: "POST" })).status,
    401,
  );
  assert.equal(
    (
      await api(url(orgId, people.anna.id), {
        token: tokenFor(people.ben.id),
        method: "POST",
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await api(url("bad-org", people.ben.id), {
        token: tokenFor(people.anna.id),
        method: "POST",
      })
    ).status,
    400,
  );
  assert.equal(
    (
      await api(url(orgId, "bad-user"), {
        token: tokenFor(people.anna.id),
        method: "POST",
      })
    ).status,
    400,
  );

  // Invited target, non-member target, and self-transfer are rejected and leave roles intact.
  for (const target of [
    people.cara.id,
    "90909090-9090-9090-9090-909090909090",
    people.anna.id,
  ]) {
    const res = await api(url(orgId, target), {
      token: tokenFor(people.anna.id),
      method: "POST",
    });
    assert.equal(res.status, 400, res.text);
    assert.deepEqual(res.body, { error: "invalid_request" });
  }

  const ok = await api(url(orgId, people.ben.id), {
    token: tokenFor(people.anna.id),
    method: "POST",
  });
  assert.equal(ok.status, 200, ok.text);
  assert.deepEqual(ok.body, {
    organization_id: orgId,
    previous_owner_user_id: people.anna.id,
    owner_user_id: people.ben.id,
  });

  // Roles changed in both callers' RLS views.
  const annaMe = await api("/api/me", { token: tokenFor(people.anna.id) });
  assert.equal(
    annaMe.body.memberships.find((m) => m.organization_id === orgId).role,
    "admin",
  );
  const benMe = await api("/api/me", { token: tokenFor(people.ben.id) });
  assert.equal(
    benMe.body.memberships.find((m) => m.organization_id === orgId).role,
    "owner",
  );

  // Anna can no longer revoke or re-transfer; Ben can now manage roles.
  assert.equal(
    (
      await api(`/api/organizations/${orgId}/members/${people.ben.id}`, {
        token: tokenFor(people.anna.id),
        method: "DELETE",
      })
    ).status,
    403,
  );
  assert.equal(
    (await api(url(orgId, people.cara.id), { token: tokenFor(people.anna.id), method: "POST" })).status,
    403,
  );
  const demoteAnna = await api(`/api/organizations/${orgId}/members/${people.anna.id}`, {
    token: tokenFor(people.ben.id),
    method: "PATCH",
    body: { role: "member" },
  });
  assert.equal(demoteAnna.status, 200);

  // Both remain active members and see the audited transfer.
  const audit = await api(`/api/organizations/${orgId}/audit`, {
    token: tokenFor(people.anna.id),
  });
  assert.ok(
    audit.body.events.some(
      (e) =>
        e.action === "ownership_transferred" &&
        e.actor_user_id === people.anna.id &&
        e.subject_user_id === people.ben.id &&
        e.details.previous_owner_new_role === "admin",
    ),
  );
});
