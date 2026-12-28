import { createHmac, timingSafeEqual } from "node:crypto";

export const MIN_SECRET_BYTES = 32;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export function isUuid(value) {
  return typeof value === "string" && UUID_RE.test(value);
}

function secretKey(secret) {
  const key = Buffer.isBuffer(secret) ? secret : Buffer.from(String(secret ?? ""), "utf8");
  if (key.length < MIN_SECRET_BYTES) {
    throw new Error("JWT secret must be at least 32 bytes for HS256");
  }
  return key;
}

function decodeBase64Url(segment) {
  if (typeof segment !== "string" || !BASE64URL_RE.test(segment)) {
    return null;
  }
  const decoded = Buffer.from(segment, "base64url");
  // Reject non-canonical base64url (padding or non-zero trailing bits).
  if (decoded.toString("base64url") !== segment) {
    return null;
  }
  return decoded;
}

function parseJsonSegment(segment) {
  const bytes = decodeBase64Url(segment);
  if (bytes === null) return null;
  try {
    const value = JSON.parse(bytes.toString("utf8"));
    if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
    return value;
  } catch {
    return null;
  }
}

function defaultNowSeconds() {
  return Math.floor(Date.now() / 1000);
}

/**
 * Verifies an HS256 JWT and returns its UUID subject.
 * Throws only on invalid configuration (weak secret); invalid tokens return null
 * so callers cannot distinguish attack attempts from malformed input.
 */
export function verifyHs256Token(token, { secret, audience, issuer, now = defaultNowSeconds }) {
  const key = secretKey(secret);
  if (typeof token !== "string" || typeof audience !== "string" || audience.length === 0) {
    return null;
  }

  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const header = parseJsonSegment(parts[0]);
  if (header === null || header.alg !== "HS256") return null;

  const expectedMac = createHmac("sha256", key).update(`${parts[0]}.${parts[1]}`).digest();
  const signature = decodeBase64Url(parts[2]);
  if (
    signature === null ||
    signature.length !== expectedMac.length ||
    !timingSafeEqual(signature, expectedMac)
  ) {
    return null;
  }

  const claims = parseJsonSegment(parts[1]);
  if (claims === null || !isUuid(claims.sub)) return null;

  const audienceOk =
    claims.aud === audience ||
    (Array.isArray(claims.aud) &&
      claims.aud.every((item) => typeof item === "string") &&
      claims.aud.includes(audience));
  if (!audienceOk) return null;

  if (issuer !== undefined && issuer !== null && issuer !== "" && claims.iss !== issuer) {
    return null;
  }

  const nowSec = now();
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || nowSec >= claims.exp) {
    return null;
  }
  if (
    claims.nbf !== undefined &&
    (typeof claims.nbf !== "number" || !Number.isFinite(claims.nbf) || nowSec < claims.nbf)
  ) {
    return null;
  }

  return claims.sub;
}

export function signHs256Token(
  { subject, secret, audience, issuer, ttlSeconds = 3600 },
  { now = defaultNowSeconds } = {},
) {
  const key = secretKey(secret);
  if (!isUuid(subject)) {
    throw new Error("subject must be a UUID");
  }
  const iat = now();
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const claims = { sub: subject, aud: audience, iat, exp: iat + ttlSeconds };
  if (issuer) claims.iss = issuer;
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signature = createHmac("sha256", key)
    .update(`${header}.${payload}`)
    .digest("base64url");
  return { token: `${header}.${payload}.${signature}`, expiresAt: iat + ttlSeconds };
}

export function extractBearerToken(authorizationHeader) {
  if (typeof authorizationHeader !== "string") return null;
  const match = /^Bearer\s+(\S+)$/i.exec(authorizationHeader.trim());
  return match ? match[1] : null;
}
