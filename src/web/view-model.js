const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isValidUuid(value) {
  return typeof value === "string" && UUID_RE.test(value.trim());
}

/**
 * Splits /api/me into view lists using only what RLS revealed to the caller.
 * Active organizations come from `organizations` (RLS-visible to active members
 * only); pending invitations and revoked rows come from `memberships`.
 */
export function deriveSessionView(me) {
  const user = me?.user ?? null;
  const memberships = Array.isArray(me?.memberships) ? me.memberships : [];
  const organizations = Array.isArray(me?.organizations) ? me.organizations : [];
  const orgNames = new Map(organizations.map((org) => [org.id, org.name]));

  const activeOrgs = [];
  const pendingInvitations = [];
  const revokedMemberships = [];

  for (const m of memberships) {
    if (m.status === "active" && orgNames.has(m.organization_id)) {
      activeOrgs.push({
        id: m.organization_id,
        name: orgNames.get(m.organization_id),
        role: m.role,
      });
    } else if (m.status === "invited") {
      pendingInvitations.push({
        membershipId: m.id,
        organizationId: m.organization_id,
        role: m.role,
      });
    } else if (m.status === "revoked") {
      revokedMemberships.push({
        membershipId: m.id,
        organizationId: m.organization_id,
        role: m.role,
      });
    }
  }

  activeOrgs.sort((a, b) => a.name.localeCompare(b.name));

  return { user, activeOrgs, pendingInvitations, revokedMemberships };
}

/**
 * Mirrors server RPC rules to decide which controls to show. This is display
 * logic only; PostgreSQL RPCs and RLS remain the authorization boundary.
 */
export function memberRowView(member, myRole) {
  const isOwnerActor = myRole === "owner";
  const isOwnerTarget = member.role === "owner";
  const isActive = member.status === "active";
  const isRevoked = member.status === "revoked";

  const nextRoles =
    isOwnerActor && isActive && !isOwnerTarget
      ? ["member", "admin"].filter((role) => role !== member.role)
      : [];

  return {
    userId: member.user_id,
    membershipId: member.membership_id,
    fullName: member.full_name,
    email: member.email,
    role: member.role,
    status: member.status,
    nextRoles,
    canChangeRole: nextRoles.length > 0,
    canRevoke: isOwnerActor && !isOwnerTarget && !isRevoked,
    canTransferOwnership: isOwnerActor && isActive && !isOwnerTarget,
    revokeLabel: member.status === "invited" ? "Cancel invite" : "Revoke access",
  };
}

export function shortId(value) {
  if (typeof value !== "string" || value.length < 12) return String(value ?? "");
  return `${value.slice(0, 8)}...${value.slice(-4)}`;
}

function personLabel(userId, membersById) {
  const member = membersById.get(userId);
  if (!member) return `user ${shortId(userId)}`;
  return member.full_name ? `${member.full_name} (${member.email})` : member.email;
}

export function auditEventView(event, members = []) {
  const membersById = new Map(members.map((m) => [m.user_id, m]));
  const actor = personLabel(event.actor_user_id, membersById);
  const subject = personLabel(event.subject_user_id, membersById);
  const details = event.details && typeof event.details === "object" ? event.details : {};

  let summary;
  switch (event.action) {
    case "organization_created":
      summary = `${actor} created the organization${details.name ? ` "${details.name}"` : ""}`;
      break;
    case "member_invited":
      summary = `${actor} invited ${subject} as ${details.role ?? "member"}`;
      break;
    case "invitation_accepted":
      summary = `${subject} accepted their invitation (${details.role ?? "member"})`;
      break;
    case "invitation_revoked":
      summary = `${actor} cancelled ${subject}'s pending invitation`;
      break;
    case "member_role_changed":
      summary = `${actor} changed ${subject}'s role from ${details.old_role ?? "?"} to ${details.new_role ?? "?"}`;
      break;
    case "member_revoked":
      summary = `${actor} revoked ${subject}'s access`;
      break;
    case "ownership_transferred":
      summary = `${actor} transferred ownership to ${subject} (former owner is now admin)`;
      break;
    default:
      summary = `${actor} performed ${event.action} on ${subject}`;
  }

  return {
    id: event.id,
    action: event.action,
    summary,
    createdAt: event.created_at,
  };
}

export function describeError(status, code) {
  switch (code) {
    case "unauthorized":
      return "Sign-in required or token expired. Provide a valid bearer token.";
    case "forbidden":
      return "Not allowed: your current role in this organization cannot perform that action.";
    case "conflict":
      return "Conflict: that membership already exists or is already pending/active.";
    case "invalid_request":
      return "Invalid input. Check UUIDs, email address, and role values.";
    case "unprocessable_entity":
      return "User profile is not provisioned in Relaydesk yet (ask an admin to add the user row).";
    case "payload_too_large":
      return "Request body is too large.";
    case "not_found":
      return "Endpoint or resource not found.";
    case "internal_error":
      return "Unexpected server error. Check the API server logs.";
    default:
      return `Request failed (HTTP ${status})${code ? `: ${code}` : ""}.`;
  }
}

/**
 * Safe subject extraction for display when a token belongs to an unprovisioned
 * user. Never used for authorization; the API verifies every token.
 */
export function tokenSubjectForDisplay(token) {
  try {
    const parts = String(token).split(".");
    if (parts.length !== 3) return null;
    const base64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const bytes = Uint8Array.from(atob(base64), (ch) => ch.charCodeAt(0));
    const payload = JSON.parse(new TextDecoder().decode(bytes));
    return isValidUuid(payload.sub) ? payload.sub : null;
  } catch {
    return null;
  }
}
