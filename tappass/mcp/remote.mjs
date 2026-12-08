#!/usr/bin/env node
// TapPass Sign MCP, remote version: https://sign.tappass.ai/mcp for claude.ai (web, desktop, phone) and Claude Code.
//
// The same tools as the local version (tools.mjs): read documents, templates and contacts, prepare drafts.
// Nothing can be sent, signed or deleted from here.
//
// Login: OAuth 2.1 (authorization code + PKCE S256, dynamic client registration), as the MCP spec asks.
//  - /oauth/authorize sits behind Cloudflare Access (the TapPass Sign application, Google login, tappass.ai and
//    cogniqor.ai only). This server checks the Access token itself (signature, issuer, audience, expiry, domain)
//    and shows a consent page; nothing is granted without the person pressing Allow.
//  - Redirects go only to Claude's own callbacks (claude.ai, claude.com) and to localhost (Claude Code).
//  - Every person acts as themselves: the SSO bridge (internal network mcp-net) gives an OpenSign session
//    for the signed-in email, the same way the Google login of the web app does. This server holds no master key.
//  - Access tokens last 1 hour, refresh tokens at most 30 days from the login (rotated at every use; a reused
//    refresh token revokes the whole login). Only SHA-256 hashes of tokens are stored (/data/store.json).
//
// Env: PUBLIC_URL, OPENSIGN_API, ACCESS_TEAM_DOMAIN, ACCESS_AUD, ALLOWED_EMAIL_DOMAINS, BRIDGE_URL, MCP_BRIDGE_SECRET,
//      DATA_DIR, PORT.

import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { createSignServer } from "./tools.mjs";

const PUBLIC_URL = (process.env.PUBLIC_URL || "https://sign.tappass.ai").replace(/\/+$/, "");
const RESOURCE = `${PUBLIC_URL}/mcp`;
const API = process.env.OPENSIGN_API || "http://caddy:3003/api/app";
const APP_ID = process.env.OPENSIGN_APP_ID || "opensign";
const TEAM = (process.env.ACCESS_TEAM_DOMAIN || "").replace(/\/+$/, "");
const AUD = process.env.ACCESS_AUD || "";
const ALLOWED = (process.env.ALLOWED_EMAIL_DOMAINS || "").split(",").map((d) => d.trim().toLowerCase()).filter(Boolean);
const BRIDGE_URL = (process.env.BRIDGE_URL || "").replace(/\/+$/, "");
const BRIDGE_SECRET = process.env.MCP_BRIDGE_SECRET || "";
const DATA_DIR = process.env.DATA_DIR || "/data";
const PORT = Number(process.env.PORT || 8093);

const ACCESS_TTL = 3600 * 1000;
const LOGIN_TTL = 30 * 86400 * 1000;
const CODE_TTL = 5 * 60 * 1000;
const CONSENT_TTL = 10 * 60 * 1000;
const MAX_CLIENTS = 200;
const MAX_BODY = 22 * 1024 * 1024; // a 15 MB PDF as base64 inside JSON-RPC
const SCOPE = "sign";

for (const [k, v] of Object.entries({ ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: AUD, BRIDGE_URL, MCP_BRIDGE_SECRET: BRIDGE_SECRET })) {
  if (!v) { console.error(`missing ${k}`); process.exit(1); }
}
if (!ALLOWED.length) { console.error("missing ALLOWED_EMAIL_DOMAINS"); process.exit(1); }

const log = (...a) => console.log(new Date().toISOString(), ...a);
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const rand = (n = 32) => crypto.randomBytes(n).toString("base64url");
const now = () => Date.now();

// ---- store (hashes only) ---------------------------------------------------------------------

const STORE_FILE = path.join(DATA_DIR, "store.json");
let store = { clients: {}, access: {}, refresh: {}, used: {} };
try { store = { ...store, ...JSON.parse(fs.readFileSync(STORE_FILE, "utf8")) }; } catch { /* first start */ }

function save() {
  const t = now();
  for (const k of ["access", "refresh", "used"]) for (const [h, r] of Object.entries(store[k])) if (r.exp < t) delete store[k][h];
  const tmp = `${STORE_FILE}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(store), { mode: 0o600 });
  fs.renameSync(tmp, STORE_FILE);
}

const codes = new Map(); // sha(code) -> {client_id, redirect_uri, challenge, email, exp}
const consents = new Map(); // id -> {params, email, exp}

// ---- small helpers ---------------------------------------------------------------------------

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function json(res, status, obj, extra = {}) {
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", ...extra });
  res.end(JSON.stringify(obj));
}
const oauthError = (res, status, error, description) => json(res, status, { error, error_description: description });

async function readBody(req, limit) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > limit) throw Object.assign(new Error("body too large"), { status: 413 });
    chunks.push(c);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function formOrJson(req) {
  const text = await readBody(req, 64 * 1024);
  const type = String(req.headers["content-type"] || "");
  if (type.includes("application/json")) { try { return JSON.parse(text || "{}"); } catch { return {}; } }
  return Object.fromEntries(new URLSearchParams(text));
}

const clientIp = (req) => String(req.headers["cf-connecting-ip"] || req.socket.remoteAddress || "");

// fixed-window rate limits, in memory
const hits = new Map();
function limited(key, max, windowMs) {
  const t = now();
  const h = hits.get(key);
  if (!h || h.reset < t) { hits.set(key, { n: 1, reset: t + windowMs }); return false; }
  h.n += 1;
  return h.n > max;
}
setInterval(() => { const t = now(); for (const [k, h] of hits) if (h.reset < t) hits.delete(k); }, 60_000).unref();

// Claude's own callbacks, and loopback for Claude Code (any port; RFC 8252).
function allowedRedirect(uri) {
  let u;
  try { u = new URL(uri); } catch { return false; }
  if (u.hash || u.username || u.password) return false;
  if (u.protocol === "https:" && ["claude.ai", "claude.com"].includes(u.hostname) && u.pathname === "/api/mcp/auth_callback" && !u.port) return true;
  if (u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)) return true;
  return false;
}

// ---- Cloudflare Access token (same check as sso-bridge/server.mjs) -------------------------

let keys = new Map();
let keysFetchedAt = 0;
async function loadKeys(force = false) {
  if (!force && keys.size && now() - keysFetchedAt < 3600 * 1000) return;
  const r = await fetch(`${TEAM}/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error(`certs fetch failed: ${r.status}`);
  const next = new Map();
  for (const jwk of (await r.json()).keys || []) if (jwk.kty === "RSA" && jwk.kid) next.set(jwk.kid, crypto.createPublicKey({ key: jwk, format: "jwk" }));
  if (!next.size) throw new Error("no signing keys");
  keys = next;
  keysFetchedAt = now();
}
const b64urlJson = (s) => JSON.parse(Buffer.from(s, "base64url").toString("utf8"));
async function accessEmail(req) {
  const parts = String(req.headers["cf-access-jwt-assertion"] || "").split(".");
  if (parts.length !== 3) throw new Error("no Access token");
  const header = b64urlJson(parts[0]);
  const claims = b64urlJson(parts[1]);
  if (header.alg !== "RS256") throw new Error("unexpected alg");
  await loadKeys();
  let key = keys.get(header.kid);
  if (!key) { await loadKeys(true); key = keys.get(header.kid); }
  if (!key) throw new Error("unknown signing key");
  if (!crypto.verify("RSA-SHA256", Buffer.from(`${parts[0]}.${parts[1]}`), key, Buffer.from(parts[2], "base64url"))) throw new Error("bad signature");
  const t = Math.floor(now() / 1000);
  const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!auds.includes(AUD)) throw new Error("wrong audience");
  if (claims.iss !== TEAM) throw new Error("wrong issuer");
  if (typeof claims.exp !== "number" || claims.exp < t - 30) throw new Error("expired");
  const email = String(claims.email || "").trim().toLowerCase();
  if (!email || !ALLOWED.some((d) => email.endsWith(`@${d}`))) throw new Error(`domain not allowed: ${email || "no email"}`);
  return email;
}

// ---- OpenSign sessions through the SSO bridge -------------------------------------------------

const sessions = new Map(); // email -> {token, at}
async function bridgeSession(email) {
  const r = await fetch(`${BRIDGE_URL}/mcp-session`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Bridge-Secret": BRIDGE_SECRET },
    body: JSON.stringify({ email }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.sessionToken) throw Object.assign(new Error(j.error || `bridge ${r.status}`), { status: r.status });
  sessions.set(email, { token: j.sessionToken, at: now() });
  return j.sessionToken;
}
async function sessionFor(email) {
  const s = sessions.get(email);
  if (s && now() - s.at < 3600 * 1000) return s.token;
  return bridgeSession(email);
}

// ---- metadata --------------------------------------------------------------------------------

const resourceMetadata = {
  resource: RESOURCE,
  authorization_servers: [PUBLIC_URL],
  bearer_methods_supported: ["header"],
  scopes_supported: [SCOPE],
  resource_name: "TapPass Sign",
};
const asMetadata = {
  issuer: PUBLIC_URL,
  authorization_endpoint: `${PUBLIC_URL}/oauth/authorize`,
  token_endpoint: `${PUBLIC_URL}/oauth/token`,
  registration_endpoint: `${PUBLIC_URL}/oauth/register`,
  revocation_endpoint: `${PUBLIC_URL}/oauth/revoke`,
  response_types_supported: ["code"],
  grant_types_supported: ["authorization_code", "refresh_token"],
  code_challenge_methods_supported: ["S256"],
  token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
  revocation_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
  scopes_supported: [SCOPE],
};
const unauthorized = (res, error) => {
  // The root form: Cloudflare Access bypasses .well-known/* (one path level) for the whole host.
  const params = [`resource_metadata="${PUBLIC_URL}/.well-known/oauth-protected-resource"`, ...(error ? [`error="${error}"`] : [])];
  res.writeHead(401, { "Content-Type": "application/json", "WWW-Authenticate": `Bearer ${params.join(", ")}`, "Cache-Control": "no-store" });
  res.end(JSON.stringify({ error: error || "unauthorized", error_description: "Sign in to TapPass Sign first." }));
};

// ---- registration ----------------------------------------------------------------------------

async function register(req, res) {
  if (limited(`reg:${clientIp(req)}`, 20, 3600 * 1000)) return oauthError(res, 429, "slow_down", "too many registrations");
  let body;
  try { body = JSON.parse(await readBody(req, 16 * 1024) || "{}"); } catch { return oauthError(res, 400, "invalid_client_metadata", "body must be JSON"); }
  const uris = body.redirect_uris;
  if (!Array.isArray(uris) || !uris.length || uris.length > 5 || !uris.every((u) => typeof u === "string" && u.length < 500 && allowedRedirect(u))) {
    return oauthError(res, 400, "invalid_redirect_uri", "redirect_uris must be Claude's callback (claude.ai or claude.com) or a localhost address");
  }
  const method = body.token_endpoint_auth_method || "none";
  if (!asMetadata.token_endpoint_auth_methods_supported.includes(method)) return oauthError(res, 400, "invalid_client_metadata", "unsupported token_endpoint_auth_method");
  const grants = body.grant_types || ["authorization_code", "refresh_token"];
  if (!Array.isArray(grants) || !grants.every((g) => asMetadata.grant_types_supported.includes(g))) return oauthError(res, 400, "invalid_client_metadata", "unsupported grant_types");
  const responseTypes = body.response_types || ["code"];
  if (!Array.isArray(responseTypes) || responseTypes.some((t) => t !== "code")) return oauthError(res, 400, "invalid_client_metadata", "only response_type code");

  // Make room: forget clients that never got a token, oldest first.
  const ids = Object.keys(store.clients);
  if (ids.length >= MAX_CLIENTS) {
    const inUse = new Set([...Object.values(store.refresh), ...Object.values(store.access)].map((r) => r.client_id));
    const idle = ids.filter((id) => !inUse.has(id)).sort((a, b) => store.clients[a].created - store.clients[b].created);
    if (!idle.length) return oauthError(res, 503, "temporarily_unavailable", "too many clients");
    for (const id of idle.slice(0, ids.length - MAX_CLIENTS + 1)) delete store.clients[id];
  }
  const client_id = `tps_${rand(18)}`;
  const client_secret = method === "none" ? undefined : rand(32);
  const name = String(body.client_name || "Unnamed app").replace(/[\u0000-\u001f]/g, "").slice(0, 80);
  store.clients[client_id] = { redirect_uris: uris, name, method, secret: client_secret ? sha(client_secret) : null, created: now() };
  save();
  log(`oauth: registered client ${client_id} "${name}" (${method}) for ${uris.map((u) => new URL(u).host).join(", ")}`);
  return json(res, 201, {
    client_id,
    ...(client_secret ? { client_secret, client_secret_expires_at: 0 } : {}),
    client_id_issued_at: Math.floor(store.clients[client_id].created / 1000),
    client_name: name,
    redirect_uris: uris,
    token_endpoint_auth_method: method,
    grant_types: grants,
    response_types: ["code"],
    scope: SCOPE,
  });
}

// ---- authorize (behind Cloudflare Access) ----------------------------------------------------

function page(res, status, title, bodyHtml) {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
  });
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)} · TapPass Sign</title><style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#F7F7F5;color:#0E1210;margin:0}
main{max-width:30rem;margin:12vh auto;padding:2rem;background:#fff;border:1px solid #E4E4E0;border-radius:18px}
h1{font-size:1.25rem;font-weight:500;letter-spacing:-.02em;margin:1.5rem 0 .75rem}
p,li{line-height:1.5;font-size:.95rem}ul{padding-left:1.2rem}.muted{color:#5C625E;font-size:.85rem}
form{display:flex;gap:.75rem;margin-top:1.5rem}button{font:inherit;padding:.65rem 1.2rem;border-radius:12px;border:1px solid #0E1210;cursor:pointer}
.allow{background:#0E1210;color:#fff}.deny{background:#fff;color:#0E1210}
</style></head><body><main><img src="/brand/tappass-full-light.svg" alt="TapPass" height="28">${bodyHtml.replace(/^/, `<h1>${esc(title)}</h1>`)}</main></body></html>`);
}

function redirectWith(res, redirectUri, params) {
  const u = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null) u.searchParams.set(k, v);
  res.writeHead(302, { Location: u.toString(), "Cache-Control": "no-store" });
  res.end();
}

function checkAuthorizeParams(q) {
  const client = store.clients[q.client_id || ""];
  if (!client) return { fatal: "This app is not registered with TapPass Sign. Remove the connector in Claude and add it again." };
  if (!q.redirect_uri || !client.redirect_uris.includes(q.redirect_uri)) return { fatal: "The return address of this request does not match the app's registration." };
  if (q.response_type !== "code") return { error: "unsupported_response_type", client };
  if (!q.code_challenge || q.code_challenge_method !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(q.code_challenge)) return { error: "invalid_request", description: "PKCE with S256 is required", client };
  if (q.resource && q.resource.replace(/\/+$/, "") !== RESOURCE) return { error: "invalid_target", description: `resource must be ${RESOURCE}`, client };
  return { client };
}

async function authorize(req, res, url) {
  let email;
  try { email = await accessEmail(req); } catch (e) {
    log(`oauth: authorize refused: ${e.message}`);
    return page(res, 401, "Sign-in needed", "<p>This page only opens after the TapPass Google sign-in. Start again from Claude.</p>");
  }
  if (req.method === "GET") {
    const q = Object.fromEntries(url.searchParams);
    const check = checkAuthorizeParams(q);
    if (check.fatal) return page(res, 400, "Cannot connect", `<p>${esc(check.fatal)}</p>`);
    if (check.error) return redirectWith(res, q.redirect_uri, { error: check.error, error_description: check.description, state: q.state });
    for (const [id, c] of consents) if (c.exp < now()) consents.delete(id);
    const id = rand(24);
    consents.set(id, { q, email, exp: now() + CONSENT_TTL });
    const host = new URL(q.redirect_uri).host;
    return page(res, 200, "Connect to TapPass Sign", `
<p><b>${esc(check.client.name)}</b> (returns to ${esc(host)}) asks to use TapPass Sign as <b>${esc(email)}</b>.</p>
<p>It will be able to:</p>
<ul><li>read your documents, templates and contacts</li><li>add contacts and prepare drafts</li></ul>
<p>It cannot send, sign or delete anything. You send each draft yourself in TapPass Sign.</p>
<form method="post" action="/oauth/authorize"><input type="hidden" name="consent" value="${esc(id)}">
<button class="allow" name="decision" value="allow" type="submit">Allow</button>
<button class="deny" name="decision" value="deny" type="submit">Cancel</button></form>
<p class="muted">The connection lasts at most 30 days. Only allow this if you started it from Claude just now.</p>`);
  }
  if (req.method === "POST") {
    const body = Object.fromEntries(new URLSearchParams(await readBody(req, 8 * 1024)));
    const c = consents.get(body.consent || "");
    consents.delete(body.consent || "");
    if (!c || c.exp < now() || c.email !== email) return page(res, 400, "Request expired", "<p>Start the connection again from Claude.</p>");
    const { q } = c;
    if (body.decision !== "allow") {
      log(`oauth: ${email} cancelled ${q.client_id}`);
      return redirectWith(res, q.redirect_uri, { error: "access_denied", state: q.state });
    }
    // The person must have a TapPass Sign account (the bridge checks it and makes the session).
    try { await bridgeSession(email); } catch (e) {
      log(`oauth: ${email} has no usable account: ${e.message}`);
      return page(res, 403, "No TapPass Sign account", `<p>There is no TapPass Sign account for <b>${esc(email)}</b>. Ask an admin to add you.</p>`);
    }
    const code = rand(32);
    codes.set(sha(code), { client_id: q.client_id, redirect_uri: q.redirect_uri, challenge: q.code_challenge, email, exp: now() + CODE_TTL });
    log(`oauth: ${email} allowed ${q.client_id} "${store.clients[q.client_id]?.name}"`);
    return redirectWith(res, q.redirect_uri, { code, state: q.state, iss: PUBLIC_URL });
  }
  res.writeHead(405); res.end();
}

// ---- token, revoke ---------------------------------------------------------------------------

function clientAuth(req, body) {
  let id = body.client_id;
  let secret = body.client_secret;
  const basic = /^Basic\s+(.+)$/i.exec(String(req.headers.authorization || ""));
  if (basic) {
    const [u, p] = Buffer.from(basic[1], "base64").toString("utf8").split(":");
    id = decodeURIComponent(u || "");
    secret = decodeURIComponent(p || "");
  }
  const client = store.clients[id || ""];
  if (!client) return null;
  if (client.secret) {
    if (!secret) return null;
    const a = Buffer.from(sha(secret)), b = Buffer.from(client.secret);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  }
  return { id, client };
}

function issue(res, { email, client_id, family, loginExp }) {
  const access = `tpa_${rand(32)}`;
  const refresh = `tpr_${rand(32)}`;
  store.access[sha(access)] = { email, client_id, family, exp: Math.min(now() + ACCESS_TTL, loginExp) };
  store.refresh[sha(refresh)] = { email, client_id, family, exp: loginExp };
  save();
  return json(res, 200, { access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL / 1000, refresh_token: refresh, scope: SCOPE });
}

function revokeFamily(family) {
  for (const k of ["access", "refresh"]) for (const [h, r] of Object.entries(store[k])) if (r.family === family) delete store[k][h];
}

async function token(req, res) {
  if (limited(`tok:${clientIp(req)}`, 60, 60 * 1000)) return oauthError(res, 429, "slow_down", "too many requests");
  const body = await formOrJson(req);
  const auth = clientAuth(req, body);
  if (!auth) return oauthError(res, 401, "invalid_client", "unknown client or wrong secret");

  if (body.grant_type === "authorization_code") {
    const key = sha(String(body.code || ""));
    const c = codes.get(key);
    codes.delete(key); // single use
    if (!c || c.exp < now() || c.client_id !== auth.id) return oauthError(res, 400, "invalid_grant", "code unknown, used or expired");
    if (body.redirect_uri && body.redirect_uri !== c.redirect_uri) return oauthError(res, 400, "invalid_grant", "redirect_uri does not match");
    const verifier = String(body.code_verifier || "");
    if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || crypto.createHash("sha256").update(verifier).digest("base64url") !== c.challenge) {
      return oauthError(res, 400, "invalid_grant", "PKCE check failed");
    }
    if (body.resource && String(body.resource).replace(/\/+$/, "") !== RESOURCE) return oauthError(res, 400, "invalid_target", `resource must be ${RESOURCE}`);
    log(`oauth: token for ${c.email} (${auth.id})`);
    return issue(res, { email: c.email, client_id: auth.id, family: rand(12), loginExp: now() + LOGIN_TTL });
  }

  if (body.grant_type === "refresh_token") {
    const key = sha(String(body.refresh_token || ""));
    const r = store.refresh[key];
    if (!r) {
      const reused = store.used[key];
      if (reused) { revokeFamily(reused.family); delete store.used[key]; save(); log(`oauth: reused refresh token, login revoked (${reused.email})`); }
      return oauthError(res, 400, "invalid_grant", "refresh token unknown, used or expired");
    }
    if (r.client_id !== auth.id) return oauthError(res, 400, "invalid_grant", "refresh token belongs to another client");
    delete store.refresh[key];
    store.used[key] = { family: r.family, email: r.email, exp: r.exp };
    if (r.exp < now()) { save(); return oauthError(res, 400, "invalid_grant", "login expired, connect again"); }
    // Still an allowed person with an account? (A removed user loses access here.)
    try { await bridgeSession(r.email); } catch (e) {
      revokeFamily(r.family); save();
      log(`oauth: refresh refused for ${r.email}: ${e.message}`);
      return oauthError(res, 400, "invalid_grant", "account no longer available");
    }
    return issue(res, { email: r.email, client_id: r.client_id, family: r.family, loginExp: r.exp });
  }

  return oauthError(res, 400, "unsupported_grant_type", "use authorization_code or refresh_token");
}

async function revoke(req, res) {
  const body = await formOrJson(req);
  const auth = clientAuth(req, body);
  if (!auth) return oauthError(res, 401, "invalid_client", "unknown client or wrong secret");
  const key = sha(String(body.token || ""));
  const r = store.access[key] || store.refresh[key];
  if (r && r.client_id === auth.id) { revokeFamily(r.family); save(); log(`oauth: revoked a login of ${r.email}`); }
  res.writeHead(200, { "Cache-Control": "no-store" }); res.end();
}

// ---- MCP -------------------------------------------------------------------------------------

const ALLOWED_ORIGINS = new Set(["https://claude.ai", "https://claude.com", PUBLIC_URL]);

async function mcp(req, res) {
  const origin = req.headers.origin;
  if (origin && !ALLOWED_ORIGINS.has(origin)) return json(res, 403, { error: "origin not allowed" });
  const m = /^Bearer\s+(\S+)$/i.exec(String(req.headers.authorization || ""));
  if (!m) return unauthorized(res);
  const rec = store.access[sha(m[1])];
  if (!rec || rec.exp < now()) return unauthorized(res, "invalid_token");
  if (req.method !== "POST") { res.writeHead(405, { Allow: "POST" }); return res.end(); }
  if (limited(`mcp:${rec.email}`, 120, 60 * 1000)) return json(res, 429, { error: "too many requests, wait a minute" });

  let body;
  try { body = JSON.parse(await readBody(req, MAX_BODY)); } catch (e) {
    return json(res, e.status === 413 ? 413 : 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: e.status === 413 ? "request too large" : "parse error" } });
  }
  for (const msg of Array.isArray(body) ? body : [body]) {
    if (msg?.method === "tools/call") log(`mcp: ${rec.email} ${msg.params?.name}`);
  }
  const server = createSignServer({
    api: API,
    appUrl: PUBLIC_URL,
    appId: APP_ID,
    getToken: () => sessionFor(rec.email),
    onInvalidSession: () => sessions.delete(rec.email),
    mode: "remote",
  });
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on("close", () => { transport.close().catch(() => {}); server.close().catch(() => {}); });
  await server.connect(transport);
  await transport.handleRequest(req, res, body);
}

// ---- HTTP ------------------------------------------------------------------------------------

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, PUBLIC_URL);
  const p = url.pathname;
  try {
    if (p === "/healthz") { res.writeHead(200); return res.end("ok"); }
    if (p === "/.well-known/oauth-protected-resource" || p === "/.well-known/oauth-protected-resource/mcp") return json(res, 200, resourceMetadata, { "Cache-Control": "max-age=300" });
    if (p === "/.well-known/oauth-authorization-server" || p === "/.well-known/openid-configuration") return json(res, 200, asMetadata, { "Cache-Control": "max-age=300" });
    if (p === "/oauth/register" && req.method === "POST") return await register(req, res);
    if (p === "/oauth/authorize") return await authorize(req, res, url);
    if (p === "/oauth/token" && req.method === "POST") return await token(req, res);
    if (p === "/oauth/revoke" && req.method === "POST") return await revoke(req, res);
    if (p === "/mcp" || p === "/mcp/") return await mcp(req, res);
    res.writeHead(404, { "Content-Type": "text/plain" }); res.end("not found");
  } catch (e) {
    log(`error on ${req.method} ${p}: ${e.message}`);
    if (!res.headersSent) json(res, e.status === 413 ? 413 : 500, { error: e.status === 413 ? "request too large" : "server error" });
    else res.end();
  }
});

// ---- admin (container loopback only: docker exec opensign-mcp-remote node remote-admin.mjs ...) --------

http.createServer(async (req, res) => {
  try {
    const body = req.method === "POST" ? JSON.parse(await readBody(req, 4096) || "{}") : {};
    if (req.url === "/list") {
      const logins = new Map();
      for (const r of Object.values(store.refresh)) {
        const k = `${r.email} ${r.client_id}`;
        logins.set(k, { email: r.email, client: store.clients[r.client_id]?.name || r.client_id, until: new Date(r.exp).toISOString().slice(0, 10) });
      }
      return json(res, 200, { clients: Object.keys(store.clients).length, logins: [...logins.values()] });
    }
    if (req.url === "/revoke" && req.method === "POST") {
      const who = String(body.email || "").toLowerCase();
      if (!who) return json(res, 400, { error: "email, all or tests" });
      const families = new Set();
      const match = (r) => (who === "tests" ? r.family.startsWith("test-") : who === "all" || r.email === who);
      for (const k of ["access", "refresh"]) for (const r of Object.values(store[k])) if (match(r)) families.add(r.family);
      for (const f of families) revokeFamily(f);
      if (who === "all") sessions.clear(); else if (who !== "tests") sessions.delete(who);
      save();
      log(`admin: revoked ${families.size} logins of ${who}`);
      return json(res, 200, { revoked: families.size });
    }
    if (req.url === "/test-token" && req.method === "POST") {
      // A short access token without a refresh token, for tests/remote-round.mjs (no browser login).
      const email = String(body.email || "").toLowerCase();
      const minutes = Math.min(Math.max(Number(body.minutes) || 10, 1), 30);
      await bridgeSession(email);
      const access = `tpa_${rand(32)}`;
      store.access[sha(access)] = { email, client_id: "admin-test", family: `test-${rand(6)}`, exp: now() + minutes * 60_000 };
      save();
      log(`admin: test token for ${email} (${minutes} min)`);
      return json(res, 200, { access_token: access, expires_in: minutes * 60 });
    }
    json(res, 404, { error: "not found" });
  } catch (e) { json(res, 500, { error: e.message }); }
}).listen(8094, "127.0.0.1");

server.listen(PORT, () => log(`tappass sign remote mcp on :${PORT}, resource ${RESOURCE}, ${Object.keys(store.clients).length} clients, domains ${ALLOWED.join(",")}`));
