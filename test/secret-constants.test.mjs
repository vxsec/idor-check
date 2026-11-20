import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// A page whose code has route-name constants and enum self-names (which trip the "token"/"password"
// name test but hold no secret), plus one real-looking key that should be reported.
const BUNDLE = `
const API = {
  LOGIN_TOKEN: "api/auth/v4.0/user/login-with-token",
  FORGOT_PASSWORD: "api/auth/forget-password",
  VERIFY_TOKEN: "VERIFY_TOKEN",
  VALIDATE_ACCESS_TOKEN: "VALIDATE_ACCESS_TOKEN",
  SERVICE_API_KEY: "ab12CD34ef56GH78ij90kLmN"
};
`;

test("route-name constants and enum self-names are not reported as leaked secrets", async () => {
  const server = createServer((req, res) => {
    if (req.url === "/") { res.writeHead(200, { "content-type": "text/html" }); res.end('<script type="module" src="/app.js"></script>'); }
    else if (req.url === "/app.js") { res.writeHead(200, { "content-type": "application/javascript" }); res.end(BUNDLE); }
    else { res.writeHead(404); res.end(); }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  const dir = mkdtempSync(join(tmpdir(), "idor-sc-"));
  const cfgPath = join(dir, "cfg.json");
  writeFileSync(cfgPath, JSON.stringify({ baseUrl: `http://127.0.0.1:${port}` }));
  const script = new URL("../idor-check.mjs", import.meta.url).pathname;
  const out = await new Promise((resolve) => {
    const c = spawn("node", [script, "--config", cfgPath, "--i-own-this-app"], { encoding: "utf8" });
    let s = ""; c.stdout.on("data", (d) => (s += d)); c.on("close", () => resolve(s));
  });
  server.close();

  // No false alarms on route names or enum self-names:
  assert.doesNotMatch(out, /LOGIN_TOKEN/, "route-name constant reported as secret");
  assert.doesNotMatch(out, /FORGOT_PASSWORD/, "route path reported as secret");
  assert.doesNotMatch(out, /VERIFY_TOKEN|VALIDATE_ACCESS_TOKEN/, "enum self-name reported as secret");
  // The one real-looking key is still reported, and its value is masked (never shown in full):
  assert.match(out, /SERVICE_API_KEY/, "real key was not reported");
  assert.doesNotMatch(out, /ab12CD34ef56GH78ij90kLmN/, "real key value shown unmasked");
});
