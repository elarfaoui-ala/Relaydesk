import pg from "pg";

import { MIN_SECRET_BYTES } from "./auth.js";
import { createApiServer } from "./server.js";

const { Pool } = pg;

const databaseUrl =
  process.env.APP_DATABASE_URL ??
  "postgres://relaydesk_app:relaydesk_app@127.0.0.1:5433/relaydesk";
const jwtSecret = process.env.RELAYDESK_JWT_SECRET ?? "";

if (Buffer.byteLength(jwtSecret, "utf8") < MIN_SECRET_BYTES) {
  console.error("RELAYDESK_JWT_SECRET must be set and at least 32 bytes long.");
  process.exit(1);
}

// Runtime pool connects strictly as relaydesk_app (NOSUPERUSER NOBYPASSRLS).
const pool = new Pool({ connectionString: databaseUrl, max: 10 });
const server = createApiServer({
  pool,
  jwtSecret,
  audience: process.env.RELAYDESK_TOKEN_AUDIENCE ?? "relaydesk-api",
  issuer: process.env.RELAYDESK_TOKEN_ISSUER || undefined,
  devAuth: process.env.RELAYDESK_DEV_AUTH === "true",
});

const port = Number.parseInt(process.env.PORT ?? "8090", 10);
const host = process.env.HOST ?? "127.0.0.1";

server.listen(port, host, () => {
  console.log(`Relaydesk API and web UI listening on http://${host}:${port}`);
  if (process.env.RELAYDESK_DEV_AUTH === "true") {
    console.log("Development token endpoint enabled (GET /api/dev/token?sub=<uuid>)");
  }
});

async function shutdown() {
  server.close(async () => {
    await pool.end();
    process.exit(0);
  });
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
