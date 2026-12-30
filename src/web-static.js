import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const WEB_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), "web");

// Exact allowlist of public static routes to fixed file names: no user-supplied
// path is ever joined onto a filesystem path, so path traversal is impossible.
const STATIC_ROUTES = new Map([
  ["/", { file: "index.html", type: "text/html; charset=utf-8" }],
  ["/index.html", { file: "index.html", type: "text/html; charset=utf-8" }],
  ["/app.js", { file: "app.js", type: "text/javascript; charset=utf-8" }],
  ["/view-model.js", { file: "view-model.js", type: "text/javascript; charset=utf-8" }],
  ["/styles.css", { file: "styles.css", type: "text/css; charset=utf-8" }],
  ["/favicon.svg", { file: "favicon.svg", type: "image/svg+xml" }],
]);

const WEB_HEADERS = {
  "content-security-policy": [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "connect-src 'self'",
    "img-src 'self'",
    "font-src 'none'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; "),
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
};

export function isStaticRoute(method, pathname) {
  return (method === "GET" || method === "HEAD") && STATIC_ROUTES.has(pathname);
}

export async function serveStatic(req, res, pathname) {
  const entry = STATIC_ROUTES.get(pathname);
  if (!entry) return false;

  try {
    const body = await readFile(path.join(WEB_DIR, entry.file));
    res.writeHead(200, { "content-type": entry.type, ...WEB_HEADERS });
    if (req.method === "HEAD") {
      res.end();
    } else {
      res.end(body);
    }
  } catch {
    res.writeHead(500, {
      "content-type": "application/json; charset=utf-8",
      ...WEB_HEADERS,
    });
    res.end(JSON.stringify({ error: "ui_unavailable" }));
  }
  return true;
}
