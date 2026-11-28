import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Found in a Launch Gate run (2026-11-28): the page loads its config with an UNQUOTED
// <script src=/config.js>, the key is named serviceKey, and the admin export takes it in
// X-Service-Key. The old checker skipped the file, so it said "no keys" while the key opened
// every account. Public keys under public-sounding names must still not be flagged.
const KEY = "bb_live_7f3a91c2d4e8";
for (const [NAME, HDR] of [["serviceKey", "x-service-key"], ["accessKey", "x-auth-token"], ["master_key", "x-api-token"]]) test(`a key in an unquoted script file is found, and its use on an admin route is proven (${NAME} via ${HDR})`, async () => {
  const CONFIG = `window.CONFIG={apiBase:"/api",${NAME}:"${KEY}",siteKey:"6LcAbCdEfGhIjKlMnOpQrStU"};`;
  const server = createServer((req, res) => {
    if (req.url === "/") { res.writeHead(200, { "content-type": "text/html" }); res.end("<h1>Bills</h1><script src=/config.js></script><script src=/app.js></script>"); }
    else if (req.url === "/config.js") { res.writeHead(200, { "content-type": "text/javascript" }); res.end(CONFIG); }
    else if (req.url === "/app.js") { res.writeHead(200, { "content-type": "text/javascript" }); res.end("console.log(1)"); }
    else if (req.url === "/api/admin/export") {
      if (req.headers[HDR] !== KEY) { res.writeHead(403, { "content-type": "application/json" }); res.end('{"error":"forbidden"}'); return; }
      res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify([{ id: 1, email: "a@example.test" }, { id: 2, email: "b@example.test" }]));
    } else { res.writeHead(404); res.end(); }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const dir = mkdtempSync(join(tmpdir(), "idor-uq-"));
  const cfgPath = join(dir, "cfg.json");
  writeFileSync(cfgPath, JSON.stringify({ baseUrl: `http://127.0.0.1:${port}`, adminRoutes: ["/api/admin/export"] }));
  const script = new URL("../idor-check.mjs", import.meta.url).pathname;
  const out = await new Promise((resolve) => {
    const c = spawn("node", [script, "--config", cfgPath, "--i-own-this-app"], { encoding: "utf8" });
    let s = ""; c.stdout.on("data", (d) => (s += d)); c.stderr.on("data", (d) => (s += d)); c.on("close", () => resolve(s));
  });
  server.close();
  assert.match(out, new RegExp(NAME), "key in the unquoted script file was not reported");
  // The FAIL verdict must sit on the leaked-token line itself, not anywhere in the output.
  assert.match(out, new RegExp(`^FAIL[ \\t]+leaked token: ${NAME} from your page code opens /api/admin/export with no login \\(sent as ${HDR}\\)`, "m"), "the key opening the admin route was not proven");
  assert.doesNotMatch(out, new RegExp(KEY), "key value shown unmasked");
  assert.doesNotMatch(out, /siteKey/, "a public site key was reported as a secret");
});
