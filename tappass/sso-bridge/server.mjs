// TapPass Sign: log in to OpenSign with the Cloudflare Access (Google) identity.
//
// Flow: Caddy sends GET / (no query) to /sso. Cloudflare Access protects /sso, so the
// request carries a Cf-Access-Jwt-Assertion header. This service checks that token
// (signature, issuer, audience, expiry), finds the OpenSign user with the same email,
// gets a Parse session for that user, and returns a page that puts the session token in
// localStorage.accesstoken. OpenSign's own login page then finishes the login.
//
// No dependencies: Node's built-in crypto and fetch only.

import http from "node:http";
import crypto from "node:crypto";

const TEAM = (process.env.ACCESS_TEAM_DOMAIN || "").replace(/\/+$/, "");
const AUD = process.env.ACCESS_AUD || "";
const PARSE_URL = (process.env.PARSE_URL || "http://server:8080/app").replace(/\/+$/, "");
const APP_ID = process.env.APP_ID || "opensign";
const MASTER_KEY = process.env.MASTER_KEY || "";
const ALLOWED = (process.env.ALLOWED_EMAIL_DOMAINS || "")
  .split(",").map((d) => d.trim().toLowerCase()).filter(Boolean);
const SESSION_DAYS = Number(process.env.SSO_SESSION_DAYS || 30);
const PORT = Number(process.env.PORT || 8090);
const INSTALLATION_ID = "tappass-sso-bridge";
// Internal endpoint for the remote MCP (mcp/remote.mjs): only on the private network mcp-net, with a shared secret.
const MCP_SECRET = process.env.MCP_BRIDGE_SECRET || "";
const MCP_LISTEN = process.env.MCP_BRIDGE_LISTEN || ""; // host:port on mcp-net, e.g. 10.231.48.3:8092
const MCP_INSTALLATION_ID = "tappass-sign-mcp-remote";

for (const [k, v] of Object.entries({ ACCESS_TEAM_DOMAIN: TEAM, ACCESS_AUD: AUD, MASTER_KEY })) {
  if (!v) { console.error(`missing ${k}`); process.exit(1); }
}
if (!ALLOWED.length) { console.error("missing ALLOWED_EMAIL_DOMAINS"); process.exit(1); }

// ---- Cloudflare Access token check -------------------------------------------------

let keys = new Map(); // kid -> KeyObject
let keysFetchedAt = 0;

async function loadKeys(force = false) {
  if (!force && keys.size && Date.now() - keysFetchedAt < 60 * 60 * 1000) return;
  const r = await fetch(`${TEAM}/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error(`certs fetch failed: ${r.status}`);
  const body = await r.json();
  const next = new Map();
  for (const jwk of body.keys || []) {
    if (jwk.kty === "RSA" && jwk.kid) next.set(jwk.kid, crypto.createPublicKey({ key: jwk, format: "jwk" }));
  }
  if (!next.size) throw new Error("no signing keys in certs response");
  keys = next;
  keysFetchedAt = Date.now();
}

const b64urlJson = (s) => JSON.parse(Buffer.from(s, "base64url").toString("utf8"));

async function verifyAccessJwt(token) {
  const parts = (token || "").split(".");
  if (parts.length !== 3) throw new Error("malformed token");
  const header = b64urlJson(parts[0]);
  const claims = b64urlJson(parts[1]);
  if (header.alg !== "RS256") throw new Error(`unexpected alg ${header.alg}`);
  await loadKeys();
  let key = keys.get(header.kid);
  if (!key) { await loadKeys(true); key = keys.get(header.kid); }
  if (!key) throw new Error("unknown signing key");
  const ok = crypto.verify("RSA-SHA256", Buffer.from(`${parts[0]}.${parts[1]}`), key, Buffer.from(parts[2], "base64url"));
  if (!ok) throw new Error("bad signature");
  const now = Math.floor(Date.now() / 1000);
  const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!auds.includes(AUD)) throw new Error("wrong audience");
  if (claims.iss !== TEAM) throw new Error("wrong issuer");
  if (typeof claims.exp !== "number" || claims.exp < now - 30) throw new Error("expired");
  if (typeof claims.nbf === "number" && claims.nbf > now + 30) throw new Error("not yet valid");
  const email = String(claims.email || "").trim().toLowerCase();
  if (!email) throw new Error("no email in token");
  return email;
}

// ---- Parse (OpenSign) -------------------------------------------------------------

async function parse(method, path, { query, body } = {}) {
  const url = new URL(`${PARSE_URL}${path}`);
  for (const [k, v] of Object.entries(query || {})) url.searchParams.set(k, typeof v === "string" ? v : JSON.stringify(v));
  const r = await fetch(url, {
    method,
    headers: {
      "X-Parse-Application-Id": APP_ID,
      "X-Parse-Master-Key": MASTER_KEY,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`parse ${method} ${path} -> ${r.status}: ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : {};
}

async function findUser(email) {
  const res = await parse("GET", "/classes/_User", {
    query: { where: { $or: [{ email }, { username: email }] }, keys: "objectId,email,username,emailVerified", limit: "2" },
  });
  const users = res.results || [];
  return users.length === 1 ? users[0] : null;
}

const userPointer = (id) => ({ __type: "Pointer", className: "_User", objectId: id });

async function sessionFor(userId, installationId = INSTALLATION_ID) {
  const now = Date.now();
  const res = await parse("GET", "/classes/_Session", {
    query: { where: { user: userPointer(userId), installationId }, keys: "sessionToken,expiresAt", limit: "100" },
  });
  let reuse = null;
  for (const s of res.results || []) {
    const exp = Date.parse(s.expiresAt?.iso || "");
    if (!exp || exp < now) {
      await parse("DELETE", `/classes/_Session/${s.objectId}`).catch(() => {});
    } else if (!reuse && exp > now + 24 * 3600 * 1000 && s.sessionToken) {
      reuse = s.sessionToken;
    }
  }
  if (reuse) return reuse;
  const sessionToken = `r:${crypto.randomBytes(16).toString("hex")}`;
  await parse("POST", "/classes/_Session", {
    body: {
      user: userPointer(userId),
      sessionToken,
      expiresAt: { __type: "Date", iso: new Date(now + SESSION_DAYS * 86400 * 1000).toISOString() },
      createdWith: { action: "login", authProvider: installationId === INSTALLATION_ID ? "cloudflare-access" : installationId },
      restricted: false,
      installationId,
    },
  });
  return sessionToken;
}

// ---- HTTP -------------------------------------------------------------------------

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function page(res, status, title, bodyHtml, script = "") {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title><style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;padding:0 1rem;color:#1d2b22}a{color:#146430}</style></head>
<body><img src="/brand/tappass-logo-full.png" alt="TapPass" height="32"><h1 style="font-size:1.25rem">${esc(title)}</h1>${bodyHtml}${script ? `<script>${script}</script>` : ""}</body></html>`);
}

const passwordLink = `<p><a href="/?password=1">Log in with your OpenSign password instead</a></p>`;

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  if (url.pathname === "/healthz") { res.writeHead(200); return res.end("ok"); }
  if (url.pathname !== "/sso" || req.method !== "GET") { res.writeHead(404); return res.end(); }

  let email = "";
  try {
    email = await verifyAccessJwt(req.headers["cf-access-jwt-assertion"]);
  } catch (e) {
    console.warn(`sso refused: ${e.message}`);
    return page(res, 401, "Google sign-in not found", `<p>This page only works behind Cloudflare Access.</p>${passwordLink}`);
  }
  if (!ALLOWED.some((d) => email.endsWith(`@${d}`))) {
    console.warn(`sso refused: domain not allowed for ${email}`);
    return page(res, 403, "Not allowed", `<p>${esc(email)} cannot use TapPass Sign.</p>`);
  }
  try {
    const user = await findUser(email);
    if (!user) {
      console.warn(`sso: no OpenSign user for ${email}`);
      return page(res, 404, "No TapPass Sign account yet",
        `<p>There is no TapPass Sign account for <b>${esc(email)}</b>. Ask an admin to add you under Users.</p>${passwordLink}`);
    }
    // Google (via Access) has verified this address, so OpenSign need not ask for an emailed code.
    if (user.emailVerified !== true) {
      await parse("PUT", `/classes/_User/${user.objectId}`, { body: { emailVerified: true } });
    }
    const token = await sessionFor(user.objectId);
    console.log(`sso ok: ${email}`);
    // OpenSign's login page reads localStorage.accesstoken and finishes the login itself.
    return page(res, 200, "Signing you in…", `<p>Signing you in…</p>`,
      // The Parse SDK keeps its own copy of the current user; OpenSign's route check reads it.
      `try{localStorage.setItem("accesstoken",${JSON.stringify(token)});` +
      `localStorage.setItem(${JSON.stringify(`Parse/${APP_ID}/currentUser`)},${JSON.stringify(JSON.stringify({
        objectId: user.objectId, username: user.username || email, email: user.email || email, sessionToken: token, className: "_User",
      }))});}catch(e){}location.replace("/?sso=1");`);
  } catch (e) {
    console.error(`sso error for ${email}: ${e.message}`);
    return page(res, 502, "Sign-in failed", `<p>Something went wrong. Try again in a minute.</p>${passwordLink}`);
  }
});

server.listen(PORT, () => console.log(`tappass sso bridge on :${PORT}, aud ${AUD.slice(0, 8)}…, domains ${ALLOWED.join(",")}`));

// ---- Internal: OpenSign sessions for the remote MCP ----------------------------------------
//
// POST /mcp-session {"email": "..."} with header X-Bridge-Secret. The remote MCP calls this after a person
// signed in (Cloudflare Access, checked by the MCP) and on every token refresh, so a removed user loses
// access within the hour. Same rules as /sso: allowed domains only, an existing OpenSign user only.
// Answers {sessionToken} (installationId tappass-sign-mcp-remote, 30 days, reused while valid), or an error.

if (MCP_SECRET && MCP_LISTEN) {
  const [host, port] = [MCP_LISTEN.slice(0, MCP_LISTEN.lastIndexOf(":")), Number(MCP_LISTEN.slice(MCP_LISTEN.lastIndexOf(":") + 1))];
  const secret = Buffer.from(MCP_SECRET);
  const json = (res, status, obj) => { res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" }); res.end(JSON.stringify(obj)); };
  http.createServer(async (req, res) => {
    if (req.method !== "POST" || req.url !== "/mcp-session") return json(res, 404, { error: "not found" });
    const given = Buffer.from(String(req.headers["x-bridge-secret"] || ""));
    if (given.length !== secret.length || !crypto.timingSafeEqual(given, secret)) return json(res, 401, { error: "unauthorized" });
    let body = "";
    for await (const c of req) { body += c; if (body.length > 2000) return json(res, 413, { error: "too large" }); }
    let email = "";
    try { email = String(JSON.parse(body).email || "").trim().toLowerCase(); } catch { return json(res, 400, { error: "bad json" }); }
    if (!/^[^@\s]+@[^@\s]+$/.test(email)) return json(res, 400, { error: "bad email" });
    if (!ALLOWED.some((d) => email.endsWith(`@${d}`))) return json(res, 403, { error: "domain not allowed" });
    try {
      const user = await findUser(email);
      if (!user) return json(res, 404, { error: "no TapPass Sign account for this email" });
      const sessionToken = await sessionFor(user.objectId, MCP_INSTALLATION_ID);
      console.log(`mcp session ok: ${email}`);
      return json(res, 200, { sessionToken });
    } catch (e) {
      console.error(`mcp session error for ${email}: ${e.message}`);
      return json(res, 502, { error: "lookup failed" });
    }
  }).listen(port, host, () => console.log(`mcp session endpoint on ${host}:${port}`));
}
