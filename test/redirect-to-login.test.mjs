// An app that answers logged-out visitors with "go to the sign-in page" (a 307) must count as refusing them,
// while a redirect somewhere else (not a login page) must stay unclear, never a pass.
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import { writeFileSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function serve(where) {
  return http.createServer((req, res) => {
    const who = req.headers["x-as"];
    if (req.url === "/") { res.writeHead(200, { "content-type": "text/html" }); return res.end("<p>hi</p>"); }
    const m = req.url.match(/^\/api\/notes\/(a|b)$/);
    if (!m) { res.writeHead(404); return res.end(); }
    if (!who) { res.writeHead(307, { location: where }); return res.end(); }
    if (who !== m[1]) { res.writeHead(404, { "content-type": "application/json" }); return res.end('{"error":"not found"}'); }
    res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ id: m[1], body: `private note of ${m[1]}` }));
  });
}
async function run(where) {
  const srv = serve(where); await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const dir = mkdtempSync(join(tmpdir(), "idor-redirect-"));
  const base = `http://127.0.0.1:${srv.address().port}`;
  writeFileSync(join(dir, "c.json"), JSON.stringify({ baseUrl: base, accounts: { a: { headers: { "x-as": "a" } }, b: { headers: { "x-as": "b" } } }, routes: [{ path: "/api/notes/{id}", id: "b", ownedBy: "b" }] }));
  await new Promise((r) => spawn(process.execPath, ["idor-check.mjs", "--config", join(dir, "c.json"), "--delay", "0", "--json", join(dir, "o.json")], { stdio: "ignore" }).on("exit", r));
  srv.close();
  return JSON.parse(readFileSync(join(dir, "o.json"), "utf8")).results.filter((x) => /logged out/.test(x.what));
}
test("redirect to the sign-in page counts as refused", async () => {
  for (const where of ["/sign-in", "http://127.0.0.1:1/login?next=/x", "/auth/session"]) {
    const lo = await run(where);
    assert.ok(lo.length > 0, "a logged-out test ran");
    assert.ok(lo.every((x) => x.verdict === "PASS"), `${where}: ${JSON.stringify(lo)}`);
  }
});
test("redirect elsewhere is not a pass", async () => {
  const lo = await run("/welcome");
  assert.ok(lo.length > 0 && lo.every((x) => x.verdict !== "PASS"), JSON.stringify(lo));
});
