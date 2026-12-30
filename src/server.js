import http from "node:http";

import {
  MIN_SECRET_BYTES,
  extractBearerToken,
  isUuid,
  signHs256Token,
  verifyHs256Token,
} from "./auth.js";
import { withUserTransaction } from "./db.js";
import { isStaticRoute, serveStatic } from "./web-static.js";

const MAX_BODY_BYTES = 16 * 1024;
const AUDIT_PAGE_LIMIT = 200;

function httpError(status, code) {
  return Object.assign(new Error(code), { httpStatus: status, publicCode: code });
}

function sendJson(res, status, body, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extraHeaders,
  });
  res.end(payload);
}

function requireUuidParam(value) {
  if (!isUuid(value)) {
    throw httpError(400, "invalid_request");
  }
  return value;
}

async function readJsonObject(req) {
  const chunks = [];
  let size = 0;
  let tooLarge = false;

  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      tooLarge = true;
      chunks.length = 0;
      continue;
    }
    if (!tooLarge) chunks.push(chunk);
  }

  if (tooLarge) throw httpError(413, "payload_too_large");
  if (chunks.length === 0) return {};

  let parsed;
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw httpError(400, "invalid_request");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw httpError(400, "invalid_request");
  }
  return parsed;
}

function isNonBlankString(value, maxLength) {
  return (
    typeof value === "string" &&
    value.trim().length > 0 &&
    value.length <= maxLength
  );
}

function mapDatabaseError(err) {
  if (err && typeof err.httpStatus === "number") {
    return { status: err.httpStatus, code: err.publicCode };
  }
  // SQLSTATE codes from RPC contracts and PostgreSQL constraints/permissions.
  switch (err?.code) {
    case "42501":
      return { status: 403, code: "forbidden" };
    case "23505":
      return { status: 409, code: "conflict" };
    case "23503":
      return { status: 422, code: "unprocessable_entity" };
    case "22023":
    case "22P02":
      return { status: 400, code: "invalid_request" };
    default:
      return { status: 500, code: "internal_error" };
  }
}

/**
 * Builds the Relaydesk HTTP API. The supplied pool must connect as relaydesk_app
 * (SELECT-only, NOBYPASSRLS). Never pass an admin/superuser pool here.
 */
export function createApiServer({
  pool,
  jwtSecret,
  audience = "relaydesk-api",
  issuer,
  devAuth = false,
  logger = (err) => console.error("relaydesk-api error:", err),
}) {
  if (!pool) throw new Error("pool is required");
  if (Buffer.byteLength(String(jwtSecret ?? ""), "utf8") < MIN_SECRET_BYTES) {
    throw new Error("jwtSecret must be at least 32 bytes for HS256");
  }

  const verifyToken = (rawToken) =>
    verifyHs256Token(rawToken, { secret: jwtSecret, audience, issuer });

  async function handleAuthenticated(req, res, pathname, subject) {
    const run = (fn) => withUserTransaction(pool, subject, fn);

    if (req.method === "GET" && pathname === "/api/me") {
      const result = await run(async (c) => {
        // RLS restricts every query to the transaction-local caller.
        const users = await c.query("SELECT id, email, full_name FROM users");
        const memberships = await c.query(
          "SELECT id, organization_id, role, status, accepted_at, revoked_at FROM memberships ORDER BY created_at, id",
        );
        // RLS returns only organizations where the caller is an active member.
        const organizations = await c.query(
          "SELECT id, name FROM organizations ORDER BY name",
        );
        return {
          user: users.rows[0] ?? null,
          memberships: memberships.rows,
          organizations: organizations.rows,
        };
      });
      sendJson(res, 200, result);
      return true;
    }

    if (req.method === "POST" && pathname === "/api/organizations") {
      const body = await readJsonObject(req);
      if (!isNonBlankString(body.name, 200)) throw httpError(400, "invalid_request");
      const org = await run((c) =>
        c.query("SELECT create_organization($1) AS id", [body.name.trim()]),
      );
      sendJson(res, 201, { organization_id: org.rows[0].id });
      return true;
    }

    let match;

    if ((match = /^\/api\/organizations\/([^/]+)\/invitations$/.exec(pathname)) && req.method === "POST") {
      const orgId = requireUuidParam(match[1]);
      const body = await readJsonObject(req);
      if (
        !isNonBlankString(body.email, 320) ||
        !body.email.includes("@") ||
        typeof body.role !== "string"
      ) {
        throw httpError(400, "invalid_request");
      }
      const invited = await run((c) =>
        c.query("SELECT invite_member($1, $2, $3) AS id", [
          orgId,
          body.email.trim(),
          body.role,
        ]),
      );
      sendJson(res, 201, { membership_id: invited.rows[0].id });
      return true;
    }

    if ((match = /^\/api\/organizations\/([^/]+)\/members$/.exec(pathname)) && req.method === "GET") {
      const orgId = requireUuidParam(match[1]);
      // SECURITY DEFINER RPC returns an empty set for non-active callers.
      const members = await run((c) =>
        c.query("SELECT * FROM list_organization_members($1)", [orgId]),
      );
      sendJson(res, 200, { members: members.rows });
      return true;
    }

    if ((match = /^\/api\/organizations\/([^/]+)\/audit$/.exec(pathname)) && req.method === "GET") {
      const orgId = requireUuidParam(match[1]);
      const events = await run((c) =>
        c.query(
          `SELECT id, organization_id, actor_user_id, action, subject_user_id, details, created_at
             FROM organization_audit_log
            WHERE organization_id = $1
            ORDER BY created_at, id
            LIMIT $2`,
          [orgId, AUDIT_PAGE_LIMIT],
        ),
      );
      sendJson(res, 200, { events: events.rows });
      return true;
    }

    if (
      (match = /^\/api\/organizations\/([^/]+)\/members\/([^/]+)\/transfer-ownership$/.exec(pathname)) &&
      req.method === "POST"
    ) {
      const orgId = requireUuidParam(match[1]);
      const targetUserId = requireUuidParam(match[2]);
      await run((c) => c.query("SELECT transfer_ownership($1, $2)", [orgId, targetUserId]));
      sendJson(res, 200, {
        organization_id: orgId,
        previous_owner_user_id: subject,
        owner_user_id: targetUserId,
      });
      return true;
    }

    if ((match = /^\/api\/organizations\/([^/]+)\/members\/([^/]+)$/.exec(pathname))) {
      const orgId = requireUuidParam(match[1]);
      const targetUserId = requireUuidParam(match[2]);
      if (req.method === "PATCH") {
        const body = await readJsonObject(req);
        if (typeof body.role !== "string") throw httpError(400, "invalid_request");
        await run((c) =>
          c.query("SELECT change_membership_role($1, $2, $3)", [
            orgId,
            targetUserId,
            body.role,
          ]),
        );
        sendJson(res, 200, { organization_id: orgId, user_id: targetUserId, role: body.role });
        return true;
      }
      if (req.method === "DELETE") {
        await run((c) =>
          c.query("SELECT revoke_membership($1, $2)", [orgId, targetUserId]),
        );
        sendJson(res, 200, { organization_id: orgId, user_id: targetUserId, status: "revoked" });
        return true;
      }
    }

    if ((match = /^\/api\/invitations\/([^/]+)\/accept$/.exec(pathname)) && req.method === "POST") {
      const membershipId = requireUuidParam(match[1]);
      await run((c) => c.query("SELECT accept_invitation($1)", [membershipId]));
      sendJson(res, 200, { status: "accepted" });
      return true;
    }

    return false;
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      const pathname = url.pathname;

      if (isStaticRoute(req.method, pathname)) {
        await serveStatic(req, res, pathname);
        return;
      }

      if (req.method === "GET" && pathname === "/healthz") {
        sendJson(res, 200, { status: "ok" });
        return;
      }

      if (req.method === "GET" && pathname === "/api/public-config") {
        sendJson(res, 200, { devAuthEnabled: devAuth === true });
        return;
      }

      // Development-only token minting; disabled unless explicitly enabled.
      if (devAuth && req.method === "GET" && pathname === "/api/dev/token") {
        const subject = requireUuidParam(url.searchParams.get("sub"));
        const { token, expiresAt } = signHs256Token({
          subject,
          secret: jwtSecret,
          audience,
          issuer,
        });
        sendJson(res, 200, {
          token,
          expires_at: new Date(expiresAt * 1000).toISOString(),
        });
        return;
      }

      // Identity comes exclusively from the verified bearer token. Headers such
      // as X-User-Id and query/body identity fields are never consulted.
      const rawToken = extractBearerToken(req.headers.authorization);
      const subject = rawToken === null ? null : verifyToken(rawToken);
      if (subject === null) {
        sendJson(
          res,
          401,
          { error: "unauthorized" },
          { "www-authenticate": "Bearer" },
        );
        return;
      }

      const handled = await handleAuthenticated(req, res, pathname, subject);
      if (!handled) {
        sendJson(res, 404, { error: "not_found" });
      }
    } catch (err) {
      const { status, code } = mapDatabaseError(err);
      if (status >= 500) logger(err);
      if (!res.headersSent) {
        sendJson(res, status, { error: code });
      } else {
        res.end();
      }
    }
  });

  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;

  return server;
}
