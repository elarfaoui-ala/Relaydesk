import test from "node:test";
import assert from "node:assert/strict";

import {
  auditEventView,
  deriveSessionView,
  describeError,
  isValidUuid,
  memberRowView,
  shortId,
  tokenSubjectForDisplay,
} from "../src/web/view-model.js";

const U = {
  anna: "11111111-1111-1111-1111-111111111111",
  ben: "22222222-2222-2222-2222-222222222222",
  cara: "33333333-3333-3333-3333-333333333333",
  org1: "aaaaaaaa-0000-0000-0000-000000000001",
  org2: "bbbbbbbb-0000-0000-0000-000000000002",
  org3: "cccccccc-0000-0000-0000-000000000003",
  m1: "dddddddd-0000-0000-0000-000000000001",
  m2: "dddddddd-0000-0000-0000-000000000002",
  m3: "dddddddd-0000-0000-0000-000000000003",
};

test("isValidUuid validates canonical UUID shape", () => {
  assert.equal(isValidUuid(U.anna), true);
  assert.equal(isValidUuid("not-a-uuid"), false);
  assert.equal(isValidUuid("11111111-1111-1111-1111"), false);
  assert.equal(isValidUuid(""), false);
  assert.equal(isValidUuid(null), false);
  assert.equal(isValidUuid(undefined), false);
});

test("deriveSessionView separates active orgs, pending invites, and revoked rows", () => {
  const view = deriveSessionView({
    user: { id: U.ben, email: "ben@example.com", full_name: "Ben" },
    organizations: [
      { id: U.org2, name: "Zeta Ops" },
      { id: U.org1, name: "Alpha Ops" },
    ],
    memberships: [
      { id: "x1", organization_id: U.org2, role: "member", status: "active" },
      { id: "x2", organization_id: U.org1, role: "owner", status: "active" },
      { id: U.m1, organization_id: U.org3, role: "admin", status: "invited" },
      { id: "x4", organization_id: U.org3, role: "member", status: "revoked" },
      // Active membership without an RLS-visible org must not be surfaced as accessible.
      { id: "x5", organization_id: "eeeeeeee-0000-0000-0000-000000000099", role: "member", status: "active" },
    ],
  });

  assert.deepEqual(view.user, { id: U.ben, email: "ben@example.com", full_name: "Ben" });
  assert.deepEqual(view.activeOrgs, [
    { id: U.org1, name: "Alpha Ops", role: "owner" },
    { id: U.org2, name: "Zeta Ops", role: "member" },
  ]);
  assert.deepEqual(view.pendingInvitations, [
    { membershipId: U.m1, organizationId: U.org3, role: "admin" },
  ]);
  assert.deepEqual(view.revokedMemberships, [
    { membershipId: "x4", organizationId: U.org3, role: "member" },
  ]);

  assert.deepEqual(deriveSessionView(null), {
    user: null,
    activeOrgs: [],
    pendingInvitations: [],
    revokedMemberships: [],
  });
  assert.deepEqual(deriveSessionView({}), {
    user: null,
    activeOrgs: [],
    pendingInvitations: [],
    revokedMemberships: [],
  });
});

test("memberRowView only offers role changes and revocation where RPC rules allow them", () => {
  const ownerTarget = { user_id: U.anna, full_name: "Anna", email: "a@x.io", role: "owner", status: "active" };
  const memberTarget = { user_id: U.ben, full_name: "Ben", email: "b@x.io", role: "member", status: "active" };
  const adminTarget = { user_id: U.cara, full_name: "Cara", email: "c@x.io", role: "admin", status: "active" };
  const invitedTarget = { user_id: U.ben, full_name: "Ben", email: "b@x.io", role: "member", status: "invited" };
  const revokedTarget = { user_id: U.ben, full_name: "Ben", email: "b@x.io", role: "member", status: "revoked" };

  // Owner actor rules.
  assert.equal(memberRowView(ownerTarget, "owner").canChangeRole, false);
  assert.equal(memberRowView(ownerTarget, "owner").canRevoke, false);
  assert.equal(memberRowView(ownerTarget, "owner").canTransferOwnership, false);
  assert.deepEqual(memberRowView(memberTarget, "owner").nextRoles, ["admin"]);
  assert.equal(memberRowView(memberTarget, "owner").canChangeRole, true);
  assert.equal(memberRowView(memberTarget, "owner").canRevoke, true);
  assert.equal(memberRowView(memberTarget, "owner").canTransferOwnership, true);
  assert.deepEqual(memberRowView(adminTarget, "owner").nextRoles, ["member"]);
  assert.equal(memberRowView(adminTarget, "owner").revokeLabel, "Revoke access");
  assert.equal(memberRowView(adminTarget, "owner").canTransferOwnership, true);

  // Invited rows can only have invitations cancelled, never role-changed or transferred to.
  const invited = memberRowView(invitedTarget, "owner");
  assert.equal(invited.canChangeRole, false);
  assert.equal(invited.canRevoke, true);
  assert.equal(invited.canTransferOwnership, false);
  assert.equal(invited.revokeLabel, "Cancel invite");

  // Revoked rows have no actions.
  const revoked = memberRowView(revokedTarget, "owner");
  assert.equal(revoked.canChangeRole, false);
  assert.equal(revoked.canRevoke, false);
  assert.equal(revoked.canTransferOwnership, false);

  // Non-owner viewers (admin or member) never see owner controls.
  for (const viewerRole of ["admin", "member", null]) {
    for (const target of [ownerTarget, memberTarget, adminTarget, invitedTarget, revokedTarget]) {
      const row = memberRowView(target, viewerRole);
      assert.equal(row.canChangeRole, false);
      assert.equal(row.canRevoke, false);
      assert.equal(row.canTransferOwnership, false);
      assert.deepEqual(row.nextRoles, []);
    }
  }
});

test("auditEventView summarizes all audit actions and falls back safely for unknown users/actions", () => {
  const members = [
    { user_id: U.anna, full_name: "Anna", email: "anna@example.com" },
    { user_id: U.ben, full_name: "Ben", email: "ben@example.com" },
  ];
  const base = { id: "e1", created_at: "2026-12-30T10:00:00Z" };
  const ev = (action, actor, subject, details = {}) => ({
    ...base,
    action,
    actor_user_id: actor,
    subject_user_id: subject,
    details,
  });

  assert.equal(
    auditEventView(ev("organization_created", U.anna, U.anna, { name: "Acme" }), members).summary,
    'Anna (anna@example.com) created the organization "Acme"',
  );
  assert.match(
    auditEventView(ev("member_invited", U.anna, U.ben, { role: "admin" }), members).summary,
    /invited Ben \(ben@example\.com\) as admin$/,
  );
  assert.match(
    auditEventView(ev("invitation_accepted", U.ben, U.ben, { role: "member" }), members).summary,
    /^Ben \(ben@example\.com\) accepted their invitation \(member\)$/,
  );
  assert.match(
    auditEventView(ev("invitation_revoked", U.anna, U.cara, {}), members).summary,
    /cancelled user 33333333\.\.\.3333's pending invitation$/,
  );
  assert.match(
    auditEventView(ev("member_role_changed", U.anna, U.ben, { old_role: "member", new_role: "admin" }), members).summary,
    /changed Ben \(ben@example\.com\)'s role from member to admin$/,
  );
  assert.match(
    auditEventView(ev("member_revoked", U.anna, U.ben, {}), members).summary,
    /revoked Ben \(ben@example\.com\)'s access$/,
  );
  assert.equal(
    auditEventView(ev("ownership_transferred", U.anna, U.ben, { previous_owner_new_role: "admin" }), members).summary,
    "Anna (anna@example.com) transferred ownership to Ben (ben@example.com) (former owner is now admin)",
  );

  const unknown = auditEventView(ev("unexpected_action", U.cara, U.ben), members);
  assert.ok(!unknown.summary.includes("undefined"));
  assert.ok(!unknown.summary.includes("[object Object]"));
  assert.equal(shortId(U.cara), "33333333...3333");
});

test("describeError maps stable API codes to user-safe messages", () => {
  assert.match(describeError(401, "unauthorized"), /token/i);
  assert.match(describeError(403, "forbidden"), /role/i);
  assert.match(describeError(409, "conflict"), /already exists/i);
  assert.match(describeError(400, "invalid_request"), /Invalid input/i);
  assert.match(describeError(422, "unprocessable_entity"), /not provisioned/i);
  assert.equal(describeError(500, undefined), "Request failed (HTTP 500).");
  assert.equal(describeError(418, "teapot"), "Request failed (HTTP 418): teapot.");
});

test("tokenSubjectForDisplay extracts a UUID subject for display only", () => {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({ sub: U.anna, aud: "relaydesk-api" })).toString("base64url");
  assert.equal(tokenSubjectForDisplay(`${header}.${payload}.sig`), U.anna);
  assert.equal(tokenSubjectForDisplay("garbage"), null);
  assert.equal(tokenSubjectForDisplay(`${header}.!!!.sig`), null);
});
