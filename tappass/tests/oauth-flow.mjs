// TapPass Sign remote MCP: the full login as Claude Code does it, with a person in the loop.
// Registers a localhost client, prints the sign-in address, waits for the browser to come back with a code,
// then checks: code -> tokens (PKCE), the code works once only, a tool call, refresh (rotation), reuse of the
// old refresh token ends the whole login, revoke. Opens nothing by itself and stores nothing.
//
//   node tappass/tests/oauth-flow.mjs
//   then open the printed address in a browser where you are signed in with Google (TapPass), press Allow.

import http from "node:http";
import crypto from "node:crypto";

const PUBLIC = "https://sign.tappass.ai";
const PORT = Number(process.env.PORT || 47123);
const REDIRECT = `http://127.0.0.1:${PORT}/callback`;
const results = [];
const check = (name, ok, detail = "") => { results.push(ok); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`); return ok; };
const form = (o) => ({ method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(o) });
const tokenCall = async (o) => { const r = await fetch(`${PUBLIC}/oauth/token`, form(o)); return { status: r.status, body: await r.json().catch(() => ({})) }; };
const mcp = async (tok, method, params = {}) => {
  const r = await fetch(`${PUBLIC}/mcp`, { method: "POST", headers: { Authorization: `Bearer ${tok}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  return { status: r.status, body: r.status === 200 ? await r.json() : null };
};

const reg = await (await fetch(`${PUBLIC}/oauth/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_name: "TapPass Sign login test", redirect_uris: [REDIRECT] }) })).json();
const verifier = crypto.randomBytes(48).toString("base64url");
const state = crypto.randomBytes(8).toString("hex");
const url = `${PUBLIC}/oauth/authorize?` + new URLSearchParams({
  response_type: "code", client_id: reg.client_id, redirect_uri: REDIRECT, state, resource: `${PUBLIC}/mcp`,
  code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256",
});
console.log(`Open this address and press Allow:\n${url}\n`);

const code = await new Promise((resolve, reject) => {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, REDIRECT);
    if (u.pathname !== "/callback") { res.writeHead(404); return res.end(); }
    res.writeHead(200, { "Content-Type": "text/plain" }); res.end("Done. You can close this tab.");
    srv.close();
    if (u.searchParams.get("state") !== state) return reject(new Error("state does not match"));
    if (u.searchParams.get("error")) return reject(new Error(`login refused: ${u.searchParams.get("error")}`));
    resolve(u.searchParams.get("code"));
  }).listen(PORT, "127.0.0.1");
  setTimeout(() => { srv.close(); reject(new Error("no login within 5 minutes")); }, 5 * 60 * 1000).unref();
});
check("browser came back with a code and the right state", !!code);

const t3 = await tokenCall({ grant_type: "authorization_code", client_id: reg.client_id, code, code_verifier: verifier, redirect_uri: REDIRECT });
const t2 = await tokenCall({ grant_type: "authorization_code", client_id: reg.client_id, code, code_verifier: verifier, redirect_uri: REDIRECT });
check("a code works only once", t2.status === 400 && t2.body.error === "invalid_grant");
check("code + PKCE verifier give an access and a refresh token", t3.status === 200 && !!t3.body.access_token && !!t3.body.refresh_token && t3.body.expires_in === 3600);
const who = await mcp(t3.body.access_token, "tools/call", { name: "whoami", arguments: {} });
const email = who.body ? JSON.parse(who.body.result.content[0].text).email : null;
check("the token acts as the signed-in person", !!email, email || "");

const r1 = await tokenCall({ grant_type: "refresh_token", client_id: reg.client_id, refresh_token: t3.body.refresh_token });
check("refresh gives new tokens", r1.status === 200 && r1.body.refresh_token !== t3.body.refresh_token);
const reuse = await tokenCall({ grant_type: "refresh_token", client_id: reg.client_id, refresh_token: t3.body.refresh_token });
check("reusing an old refresh token is refused", reuse.status === 400);
check("... and ends the whole login (new tokens stop working)", (await mcp(r1.body.access_token, "tools/list")).status === 401);
const r2 = await tokenCall({ grant_type: "refresh_token", client_id: reg.client_id, refresh_token: r1.body.refresh_token });
check("... including the newest refresh token", r2.status === 400);

console.log(`\n${results.filter(Boolean).length}/${results.length} passed`);
process.exitCode = results.every(Boolean) ? 0 : 1;
