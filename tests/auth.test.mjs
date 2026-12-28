import test from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";

import {
  extractBearerToken,
  signHs256Token,
  verifyHs256Token,
} from "../src/auth.js";
import { createApiServer } from "../src/server.js";

const SECRET = "relaydesk-test-secret-key-at-least-32-bytes";
const OTHER_SECRET = "different-test-secret-key-at-least-32-bytes";
const AUDIENCE = "relaydesk-api";
const SUB = "11111111-1111-1111-1111-111111111111";
const NOW = 1_800_000_000;

function rawJwt(header, claims, secret = SECRET) {
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const sig = createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url");
  return `${h}.${p}.${sig}`;
}

function claims(overrides = {}) {
  return { sub: SUB, aud: AUDIENCE, exp: NOW + 3600, ...overrides };
}

function verify(token, extra = {}) {
  return verifyHs256Token(token, { secret: SECRET, audience: AUDIENCE, now: () => NOW, ...extra });
}

test("verifyHs256Token accepts valid HS256 tokens with string or array audience", () => {
  assert.equal(verify(rawJwt({ alg: "HS256", typ: "JWT" }, claims())), SUB);
  assert.equal(
    verify(rawJwt({ alg: "HS256" }, claims({ aud: ["other-service", AUDIENCE] }))),
    SUB,
  );
  assert.equal(
    verify(rawJwt({ alg: "HS256" }, claims({ iss: "relaydesk-issuer" })), { issuer: "relaydesk-issuer" }),
    SUB,
  );
});

test("signHs256Token produces tokens accepted by verifyHs256Token", () => {
  const { token, expiresAt } = signHs256Token(
    { subject: SUB, secret: SECRET, audience: AUDIENCE, issuer: "iss-test" },
    { now: () => NOW },
  );
  assert.equal(expiresAt, NOW + 3600);
  assert.equal(verify(token, { issuer: "iss-test" }), SUB);
  assert.throws(() => signHs256Token({ subject: "not-a-uuid", secret: SECRET, audience: AUDIENCE }));
});

test("verifyHs256Token rejects tampering, wrong algorithm, and wrong secrets", () => {
  const valid = rawJwt({ alg: "HS256" }, claims());
  const [h, p, s] = valid.split(".");
  const forgedPayload = Buffer.from(JSON.stringify(claims({ sub: "22222222-2222-2222-2222-222222222222" }))).toString("base64url");

  const badTokens = [
    `${h}.${forgedPayload}.${s}`,
    `${h}.${p}.${s.slice(0, -2)}AA`,
    `${h}.${p}`,
    `${valid}.extra`,
    `${h}.${p}==.${s}`,
    `not-base64!*.${p}.${s}`,
    rawJwt({ alg: "none" }, claims(), ""),
    rawJwt({ alg: "HS512" }, claims()),
    rawJwt({ alg: "hs256" }, claims()),
    rawJwt({ alg: "HS256" }, claims(), OTHER_SECRET),
    "garbage",
    "",
    null,
  ];
  for (const token of badTokens) {
    assert.equal(verify(token), null, `expected rejection for ${String(token)}`);
  }
});

test("verifyHs256Token rejects invalid audience, issuer, and time claims", () => {
  const invalidClaims = [
    claims({ aud: "other-api" }),
    claims({ aud: ["other-a", "other-b"] }),
    claims({ aud: [AUDIENCE, 42] }),
    claims({ aud: undefined }),
    claims({ exp: undefined }),
    claims({ exp: NOW }), // expired exactly at exp
    claims({ exp: NOW - 1 }),
    claims({ exp: "1800003600" }),
    claims({ nbf: NOW + 1 }),
    claims({ nbf: "1800000000" }),
  ];
  for (const c of invalidClaims) {
    assert.equal(verify(rawJwt({ alg: "HS256" }, c)), null, `expected rejection for ${JSON.stringify(c)}`);
  }

  // Boundary: nbf === now is valid, and issuer must match when configured.
  assert.equal(verify(rawJwt({ alg: "HS256" }, claims({ nbf: NOW }))), SUB);
  assert.equal(verify(rawJwt({ alg: "HS256" }, claims()), { issuer: "expected-iss" }), null);
});

test("verifyHs256Token rejects non-UUID or missing subjects before touching the database", () => {
  const badSubs = [
    "",
    undefined,
    null,
    123,
    "alice",
    "' OR '1'='1",
    "11111111-1111-1111-1111-11111111111",
    "11111111-1111-1111-1111-111111111111'::uuid",
  ];
  for (const sub of badSubs) {
    assert.equal(verify(rawJwt({ alg: "HS256" }, claims({ sub }))), null, `sub=${sub} should fail`);
  }
});

test("weak secrets are rejected as configuration errors", () => {
  const token = rawJwt({ alg: "HS256" }, claims(), "short");
  assert.throws(() => verifyHs256Token(token, { secret: "short", audience: AUDIENCE }));
  assert.throws(() => signHs256Token({ subject: SUB, secret: "short", audience: AUDIENCE }));
  assert.throws(() =>
    createApiServer({ pool: {}, jwtSecret: "short" }),
  );
});

test("extractBearerToken accepts Bearer scheme case-insensitively and rejects other forms", () => {
  assert.equal(extractBearerToken("Bearer abc.def.ghi"), "abc.def.ghi");
  assert.equal(extractBearerToken("bearer abc.def.ghi"), "abc.def.ghi");
  assert.equal(extractBearerToken("BEARER   abc.def.ghi  "), "abc.def.ghi");

  for (const bad of [undefined, null, "", "Basic abc", "Bearer", "Bearer ", "Bearer a b", "Bearertoken"]) {
    assert.equal(extractBearerToken(bad), null, `expected null for ${String(bad)}`);
  }
});
