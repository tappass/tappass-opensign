// TapPass Sign API guard (security audit 2026-12-07).
//
// Caddy sends two kinds of public API requests here; everything else goes straight to OpenSign.
//  1. Login codes and mail: rate limits per email / recipient / session, and a lock after too
//     many wrong codes. OpenSign itself has no attempt limits.
//  2. Staff-only functions and routes: only with a valid Cloudflare Access cookie for the
//     TapPass Sign app (the Google login), checked here (signature, audience, issuer, expiry).
//
// Runs on the internal app network only (not on masterkey-net), so the master key is never
// accepted for requests it forwards. No dependencies. State is in memory (reset on restart).

import http from "node:http";
import crypto from "node:crypto";

const TEAM = (process.env.ACCESS_TEAM_DOMAIN || "").replace(/\/+$/, "");
const AUD = process.env.ACCESS_AUD || "";
const ALLOWED = (process.env.ALLOWED_EMAIL_DOMAINS || "").split(",").map((d) => d.trim().toLowerCase()).filter(Boolean);
const UPSTREAM = (process.env.UPSTREAM || "http://server:8080").replace(/\/+$/, "");
const PORT = Number(process.env.PORT || 8091);
if (!TEAM || !AUD || !ALLOWED.length) { console.error("missing ACCESS_TEAM_DOMAIN, ACCESS_AUD or ALLOWED_EMAIL_DOMAINS"); process.exit(1); }

const MIN = 60 * 1000, HOUR = 60 * MIN, DAY = 24 * HOUR;

// Functions only staff use (never the signer pages). Lower case.
const STAFF_FUNCTIONS = new Set([
  "adduser", "resetpassword", "updatetenant", "updateuserasadmin", "getuserlistbyorg", "recreatedoc",
  "batchdocuments", "createduplicate", "saveastemplate", "filterdocs", "getreport", "updateemailtemplates",
  "getteams", "updatepreferences", "setwidgetpreferences", "createbatchcontact", "editcontact", "gettemplate",
  "checkadminexist", "senddeleterequest", "isuserincontactbook", "savecontact", "createdocumentfromapp", "getdrive",
]);
const STAFF_ROUTES = [/^\/api\/decryptpdf\/?$/i, /^\/api\/docxtopdf\/?$/i, /^\/api\/deleteuser(\/|$)/i, /^\/api\/delete-account(\/|$)/i];

// ---- sliding-window counters ------------------------------------------------------------
const windows = new Map();
function hits(key, span) {
  const now = Date.now();
  const arr = (windows.get(key) || []).filter((t) => now - t < span);
  windows.set(key, arr);
  return arr;
}
const count = (key, span) => hits(key, span).length;
const add = (key, span) => { hits(key, span).push(Date.now()); };
const clear = (key) => windows.delete(key);
setInterval(() => { for (const [k, v] of windows) if (!v.length || Date.now() - v[v.length - 1] > DAY) windows.delete(k); }, 10 * MIN).unref();

// ---- Cloudflare Access cookie check -------------------------------------------------------
let keys = new Map(), keysAt = 0;
async function loadKeys(force) {
  if (!force && keys.size && Date.now() - keysAt < HOUR) return;
  const r = await fetch(`${TEAM}/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error(`certs ${r.status}`);
  const next = new Map();
  for (const jwk of (await r.json()).keys || []) if (jwk.kty === "RSA" && jwk.kid) next.set(jwk.kid, crypto.createPublicKey({ key: jwk, format: "jwk" }));
  if (!next.size) throw new Error("no keys");
  keys = next; keysAt = Date.now();
}
const b64json = (s) => JSON.parse(Buffer.from(s, "base64url").toString("utf8"));
async function staffEmail(req) {
  const cookie = String(req.headers.cookie || "");
  const m = cookie.match(/(?:^|;\s*)CF_Authorization=([^;]+)/);
  const token = m?.[1] || req.headers["cf-access-jwt-assertion"];
  const parts = String(token || "").split(".");
  if (parts.length !== 3) throw new Error("no Access token");
  const h = b64json(parts[0]), c = b64json(parts[1]);
  if (h.alg !== "RS256") throw new Error("bad alg");
  await loadKeys();
  let k = keys.get(h.kid);
  if (!k) { await loadKeys(true); k = keys.get(h.kid); }
  if (!k || !crypto.verify("RSA-SHA256", Buffer.from(`${parts[0]}.${parts[1]}`), k, Buffer.from(parts[2], "base64url"))) throw new Error("bad signature");
  const now = Math.floor(Date.now() / 1000);
  if (!(Array.isArray(c.aud) ? c.aud : [c.aud]).includes(AUD)) throw new Error("wrong audience");
  if (c.iss !== TEAM) throw new Error("wrong issuer");
  if (typeof c.exp !== "number" || c.exp < now) throw new Error("expired");
  const email = String(c.email || "").toLowerCase();
  if (!ALLOWED.some((d) => email.endsWith(`@${d}`))) throw new Error("domain not allowed");
  return email;
}

// ---- forwarding ---------------------------------------------------------------------------
const HOP = new Set(["host", "connection", "content-length", "transfer-encoding", "keep-alive", "upgrade", "x-parse-master-key"]);
function fwdHeaders(req) {
  const h = {};
  for (const [k, v] of Object.entries(req.headers)) if (!HOP.has(k)) h[k] = v;
  return h;
}
const upstreamPath = (url) => url.replace(/^\/api/i, "");

async function forwardBuffered(req, res, body) {
  const r = await fetch(UPSTREAM + upstreamPath(req.url), { method: req.method, headers: fwdHeaders(req), body: ["GET", "HEAD"].includes(req.method) ? undefined : body });
  const buf = Buffer.from(await r.arrayBuffer());
  const headers = {};
  r.headers.forEach((v, k) => { if (!["content-encoding", "content-length", "transfer-encoding", "connection"].includes(k)) headers[k] = v; });
  res.writeHead(r.status, headers);
  res.end(buf);
  return { status: r.status, body: buf };
}

async function forwardStream(req, res) {
  const r = await fetch(UPSTREAM + upstreamPath(req.url), {
    method: req.method, headers: fwdHeaders(req), body: ["GET", "HEAD"].includes(req.method) ? undefined : req, duplex: "half",
  });
  const headers = {};
  r.headers.forEach((v, k) => { if (!["content-encoding", "content-length", "transfer-encoding", "connection"].includes(k)) headers[k] = v; });
  res.writeHead(r.status, headers);
  if (r.body) for await (const chunk of r.body) res.write(chunk);
  res.end();
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on("data", (c) => { size += c.length; if (size > limit) { reject(new Error("body too large")); req.destroy(); } else chunks.push(c); });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}
const parseJson = (buf) => { try { return JSON.parse(buf.toString("utf8") || "{}"); } catch { return {}; } };

function refuse(res, status, msg, code = 141) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ code, error: msg }));
}

// ---- limits for login codes and mail ------------------------------------------------------
const LIMITED = new Set(["sendotpmailv1", "authloginasmail", "sendcontactbookotp", "verifycontactbookotp", "sendmailv3"]);

async function limited(fn, req, res) {
  const body = await readBody(req, 5 * 1024 * 1024);
  const p = parseJson(body);
  const email = String(p.email || "").trim().toLowerCase();
  const session = String(req.headers["x-parse-session-token"] || p._SessionToken || "");
  const sess = session ? crypto.createHash("sha256").update(session).digest("hex").slice(0, 16) : "none";

  if (fn === "sendotpmailv1") {
    if (!email) return refuse(res, 400, "Email is required.");
    if (count(`send:${email}`, 15 * MIN) >= 3 || count(`sendday:${email}`, DAY) >= 10 || count("send:all", HOUR) >= 100) {
      console.warn(`limit: code request for ${email}`);
      return refuse(res, 429, "Too many codes requested. Please wait a few minutes and try again.");
    }
    add(`send:${email}`, 15 * MIN); add(`sendday:${email}`, DAY); add("send:all", HOUR);
    clear(`fail:${email}`); // a new code gets a fresh set of attempts
    return forwardBuffered(req, res, body);
  }

  if (fn === "authloginasmail") {
    if (!email) return refuse(res, 400, "Email is required.");
    if (count(`fail:${email}`, HOUR) >= 5 || count(`failday:${email}`, DAY) >= 20 || count("fail:all", HOUR) >= 500) {
      console.warn(`limit: code attempts for ${email}`);
      return refuse(res, 429, "Too many wrong codes. Request a new code and try again.");
    }
    const r = await forwardBuffered(req, res, body);
    const ok = r.status === 200 && parseJson(r.body)?.result?.sessionToken;
    if (ok) { clear(`fail:${email}`); }
    else { add(`fail:${email}`, HOUR); add(`failday:${email}`, DAY); add("fail:all", HOUR); }
    return;
  }

  if (fn === "sendcontactbookotp") {
    if (count(`cbsend:${sess}`, 15 * MIN) >= 3) return refuse(res, 429, "Too many codes requested. Please wait a few minutes.");
    add(`cbsend:${sess}`, 15 * MIN); clear(`cbfail:${sess}`);
    return forwardBuffered(req, res, body);
  }

  if (fn === "verifycontactbookotp") {
    if (count(`cbfail:${sess}`, HOUR) >= 5) return refuse(res, 429, "Too many wrong codes. Request a new code and try again.");
    const r = await forwardBuffered(req, res, body);
    if (r.status !== 200) add(`cbfail:${sess}`, HOUR);
    return;
  }

  if (fn === "sendmailv3") {
    const to = String(p.recipient || "").trim().toLowerCase() || "none";
    if (count(`mail:${to}`, HOUR) >= 30 || count(`mailsess:${sess}`, HOUR) >= 100 || count("mail:all", HOUR) >= 300) {
      console.warn(`limit: mail to ${to}`);
      return refuse(res, 429, "Too many emails sent. Please try again later.");
    }
    add(`mail:${to}`, HOUR); add(`mailsess:${sess}`, HOUR); add("mail:all", HOUR);
    return forwardBuffered(req, res, body);
  }
}

// ---- server -------------------------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  try {
    // One slash between path parts. The web app builds some calls as baseUrl + "/functions/..." and its
    // baseUrl ends in "/" (".../api/app//functions/getsignedurl", the download of a completed document).
    // Caddy merges the slashes when it matches the route; the checks below and the forwarded request must
    // see the same path, so merge them here too, before any check.
    const raw = new URL(req.url, "http://x");
    const path = raw.pathname.replace(/\/{2,}/g, "/");
    if (path !== raw.pathname) req.url = path + raw.search;
    if (path === "/healthz") { res.writeHead(200); return res.end("ok"); }
    // The Parse SDK sends user queries as POST /classes/_User with {"_method":"GET"}. Without
    // _method the same request creates a user (sign-up): allow queries, refuse creation.
    if (/^\/api\/app\/classes\/_User\/?$/i.test(path)) {
      if (req.method === "GET") return await forwardStream(req, res);
      const body = await readBody(req, 256 * 1024);
      const m = String(parseJson(body)._method || "").toUpperCase();
      if (req.method === "POST" && m === "GET") return await forwardBuffered(req, res, body);
      console.warn(`refused user creation via ${req.method} ${path}`);
      return refuse(res, 403, "Sign-up is disabled on this server.", 119);
    }
    const fm = path.match(/^\/api\/app\/functions\/([^/]+)\/?$/i);
    const fn = fm ? decodeURIComponent(fm[1]).toLowerCase() : null;

    if (fn && LIMITED.has(fn)) return await limited(fn, req, res);

    if ((fn && STAFF_FUNCTIONS.has(fn)) || STAFF_ROUTES.some((r) => r.test(path))) {
      try {
        await staffEmail(req);
      } catch (e) {
        console.warn(`staff gate refused ${path}: ${e.message}`);
        return refuse(res, 403, "This action is only available to TapPass staff signed in with Google.", 119);
      }
      return await forwardStream(req, res);
    }
    // Every other function call passes through unchanged.
    if (fn) return await forwardStream(req, res);
    return refuse(res, 404, "Not found.", 404);
  } catch (e) {
    console.error(`guard error: ${e.message}`);
    if (!res.headersSent) refuse(res, 502, "Temporary error. Please try again.");
    else res.end();
  }
});
server.listen(PORT, () => console.log(`tappass api guard on :${PORT}`));
