// TapPass Sign: the remote MCP at https://sign.tappass.ai/mcp (mcp/remote.mjs), through Cloudflare as Claude reaches it.
//
// Checks the login rules (discovery files, client registration, Cloudflare Access in front of the consent page,
// forged Access tokens refused, PKCE codes, tokens) and then a round of tools with a short test token from the
// container's admin port (the Google login itself needs a person). The draft goes to a fresh signer at
// example.invalid; nothing is sent. Removes everything it made at the end.
//
//   node tappass/tests/remote-round.mjs

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";

const PUBLIC = "https://sign.tappass.ai";
const LOCAL = "http://127.0.0.1:3002";
const OWNER_EMAIL = process.env.OWNER_EMAIL; // the TapPass Sign account the tools act as
if (!OWNER_EMAIL) { console.error("set OWNER_EMAIL to a TapPass Sign account (tappass.ai or cogniqor.ai)"); process.exit(2); }
const RUN = crypto.randomBytes(4).toString("hex");
const SIGNER = { name: "Thomas Reed", email: `remote-${RUN}@example.invalid`, language: "fr" };
const FILE = `remote-test-${RUN}.pdf`;

const results = [];
const check = (name, ok, detail = "") => { results.push({ name, ok }); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`); return ok; };
const sh = (cmd, args) => execFileSync(cmd, args, { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
const admin = (...args) => sh("docker", ["exec", "opensign-mcp-remote", "node", "remote-admin.mjs", ...args]);
const mongo = (js) => sh("docker", ["exec", "mongo-container", "mongosh", "OpenSignDB", "--quiet", "--eval", js]);
const get = async (url, init = {}) => { const r = await fetch(url, { redirect: "manual", ...init }); return { status: r.status, headers: r.headers, text: await r.text() }; };
const post = (url, body, headers = {}) => get(url, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: typeof body === "string" ? body : JSON.stringify(body) });

let token, docId, rpcId = 0;
async function rpc(method, params, tok = token) {
  const r = await post(`${PUBLIC}/mcp`, { jsonrpc: "2.0", id: ++rpcId, method, params }, { Authorization: `Bearer ${tok}`, Accept: "application/json, text/event-stream" });
  if (r.status !== 200) return { status: r.status };
  return { status: 200, ...JSON.parse(r.text) };
}
async function tool(name, args) {
  const r = await rpc("tools/call", { name, arguments: args });
  const res = r.result || {};
  const text = res.content?.[0]?.text || "";
  return { error: !!res.isError, text, json: (() => { try { return JSON.parse(text); } catch { return null; } })() };
}

try {
  // 1. discovery
  const prm = JSON.parse((await get(`${PUBLIC}/.well-known/oauth-protected-resource`)).text);
  check("resource metadata names /mcp and this server", prm.resource === `${PUBLIC}/mcp` && prm.authorization_servers?.[0] === PUBLIC);
  const prm2 = await get(`${PUBLIC}/.well-known/oauth-protected-resource/mcp`);
  check("path form of the resource metadata is reachable (not behind Access)", prm2.status === 200);
  const as = JSON.parse((await get(`${PUBLIC}/.well-known/oauth-authorization-server`)).text);
  check("authorization server metadata: PKCE S256 and registration", as.code_challenge_methods_supported?.includes("S256") && as.registration_endpoint === `${PUBLIC}/oauth/register`);

  // 2. no token, bad token, foreign origin
  const none = await post(`${PUBLIC}/mcp`, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  check("/mcp without a token: 401 with resource_metadata", none.status === 401 && /resource_metadata="https:\/\/sign\.tappass\.ai\/\.well-known\/oauth-protected-resource"/.test(none.headers.get("www-authenticate") || ""));
  check("/mcp with a made-up token: 401", (await rpc("tools/list", {}, `tpa_${crypto.randomBytes(32).toString("base64url")}`)).status === 401);

  // 3. client registration
  const evil = await post(`${PUBLIC}/oauth/register`, { client_name: "test", redirect_uris: ["https://example.invalid/callback"] });
  check("registration with a foreign redirect address is refused", evil.status === 400, JSON.parse(evil.text).error);
  const reg = await post(`${PUBLIC}/oauth/register`, { client_name: `remote-round ${RUN}`, redirect_uris: ["https://claude.ai/api/mcp/auth_callback"], token_endpoint_auth_method: "none" });
  const client = JSON.parse(reg.text);
  check("registration with Claude's callback works", reg.status === 201 && /^tps_/.test(client.client_id || ""));

  // 4. the consent page needs the Google login (Cloudflare Access), and forged Access tokens fail
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  const q = new URLSearchParams({ response_type: "code", client_id: client.client_id, redirect_uri: "https://claude.ai/api/mcp/auth_callback", code_challenge: challenge, code_challenge_method: "S256", state: "x", resource: `${PUBLIC}/mcp` });
  const pub = await get(`${PUBLIC}/oauth/authorize?${q}`);
  check("consent page from outside goes to the Google login", pub.status === 302 && /cloudflareaccess\.com/.test(pub.headers.get("location") || ""));
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const forged = `${b64({ alg: "RS256", kid: "x" })}.${b64({ email: OWNER_EMAIL, aud: "x", iss: "https://tappass.cloudflareaccess.com", exp: 9e9 })}.${crypto.randomBytes(64).toString("base64url")}`;
  const fake = await get(`${LOCAL}/oauth/authorize?${q}`, { headers: { "Cf-Access-Jwt-Assertion": forged } });
  check("a forged Access token gets no consent page", fake.status === 401 && !/Allow/.test(fake.text));

  // 5. token endpoint
  const badCode = await get(`${PUBLIC}/oauth/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", client_id: client.client_id, code: "nope", code_verifier: verifier, redirect_uri: "https://claude.ai/api/mcp/auth_callback" }) });
  check("an unknown code gets no token", badCode.status === 400 && JSON.parse(badCode.text).error === "invalid_grant");
  const badClient = await get(`${PUBLIC}/oauth/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "refresh_token", client_id: "tps_nope", refresh_token: "x" }) });
  check("an unknown client gets no token", badClient.status === 401);

  // 6. people outside TapPass or without an account get no session
  let refused = false;
  try { admin("test-token", "someone@example.invalid", "1"); } catch { refused = true; }
  check("no token for an address outside tappass.ai / cogniqor.ai", refused);

  // 7. tools, acting as the owner, through Cloudflare
  token = admin("test-token", OWNER_EMAIL, "5");
  const init = await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "remote-round", version: "1" } });
  check("initialize through Cloudflare", init.status === 200 && init.result?.serverInfo?.name === "tappass-sign");
  const tools = (await rpc("tools/list", {})).result?.tools || [];
  const names = tools.map((t) => t.name);
  const pdfTool = tools.find((t) => t.name === "create_draft_from_pdf");
  check("remote tools: no file downloads, PDFs as base64, field placing and status", !names.includes("download_document") && !!pdfTool?.inputSchema?.properties?.pdf_base64
    && names.includes("place_signature_fields") && names.includes("signing_status") && names.length === 10, names.join(","));
  check("no tool can send, sign or delete", !names.some((n) => /send|sign_|delete|remove/.test(n)));
  const me = await tool("whoami", {});
  check("whoami is the signed-in person", me.json?.email === OWNER_EMAIL);

  const pdf = execFileSync("docker", ["exec", "-w", "/usr/src/app", "OpenSignServer-container", "node", "--input-type=module", "-e",
    "import { PDFDocument, StandardFonts } from 'pdf-lib'; const d = await PDFDocument.create(); const p = d.addPage([595, 842]);" +
    " const f = await d.embedFont(StandardFonts.Helvetica); p.drawText('TapPass Sign remote MCP test (not a contract)', { x: 50, y: 780, size: 14, font: f });" +
    " process.stdout.write(Buffer.from(await d.save()));"]);
  const draft = await tool("create_draft_from_pdf", { pdf_base64: pdf.toString("base64"), file_name: FILE, title: `REMOTE MCP TEST ${RUN} - delete me`, signers: [SIGNER] });
  docId = draft.json?.id;
  check("draft from a base64 PDF, French signer, not sent", !!docId && draft.json.status === "draft (not sent)" && draft.json.signers?.[0]?.language === "fr", draft.error ? draft.text : docId);
  check("the draft's fields are placed under the text (the PDF has no signature label)", draft.json?.fields?.placed === true && /under the text/.test(draft.json.fields.signers?.[0]?.where || ""), JSON.stringify(draft.json?.fields));
  const again = await tool("place_signature_fields", { id: docId });
  check("placing fields again without replace is refused", again.error && /already has \d+ field/.test(again.text), again.text.slice(0, 120));
  const replaced = await tool("place_signature_fields", { id: docId, replace: true });
  check("place_signature_fields with replace=true saves new fields", replaced.json?.fields?.placed === true, replaced.error ? replaced.text : "");
  const stored = JSON.parse(mongo(`JSON.stringify(db.contracts_Document.findOne({_id:${JSON.stringify(docId)}},{Placeholders:1,SignedUrl:1}))`));
  const kinds = (stored.Placeholders || []).flatMap((p) => p.placeHolder.flatMap((pg) => pg.pos.map((w) => w.type)));
  check("the stored draft has signature, name and date for the signer, and is still not sent", kinds.includes("signature") && kinds.includes("name") && kinds.includes("date") && !stored.SignedUrl, kinds.join(","));
  const notPdf = await tool("create_draft_from_pdf", { pdf_base64: Buffer.from("hello world, not a pdf").toString("base64"), file_name: "x.pdf" });
  check("a file that is not a PDF is refused", notPdf.error && /not a PDF/.test(notPdf.text));
  const doc = await tool("get_document", { id: docId });
  check("get_document shows the draft and a link to download from the app", doc.json?.status === "draft" && /^Open https:\/\/sign\.tappass\.ai\//.test(doc.json?.download || ""));
  const status = await tool("signing_status", {});
  check("signing_status answers with open documents and your own queue", Array.isArray(status.json?.documents) && Array.isArray(status.json?.waiting_for_your_signature) && !status.json.documents.some((d) => d.id === docId), status.error ? status.text : `${status.json?.open} open`);
  const listed = await tool("list_documents", { status: "drafts", search: RUN, limit: 5 });
  check("the draft is in the drafts list", (listed.json?.documents || []).some((d) => d.id === docId));

  // 8. revoke (test tokens only; real Claude logins stay)
  admin("revoke", "tests");
  check("after revoke the token no longer works", (await rpc("tools/list", {})).status === 401);
} catch (e) {
  check("no unexpected error", false, e.message);
} finally {
  if (docId) {
    mongo(`db.contracts_Document.deleteOne({_id:${JSON.stringify(docId)}});
db.contracts_Contactbook.deleteMany({Email:${JSON.stringify(SIGNER.email)}});
db.partners_DataFiles.deleteMany({FileUrl:{$regex:${JSON.stringify(FILE.replace(/\./g, "\\."))}}}); 'ok'`);
  }
  // the contact's account, if OpenSign made one, and the uploaded file
  mongo(`const ids=db.getCollection("_User").find({email:${JSON.stringify(SIGNER.email)}}).toArray().map(u=>u._id);
db.getCollection("_Session").deleteMany({_p_user:{$in:ids.map(i=>"_User$"+i)}}); db.getCollection("_User").deleteMany({_id:{$in:ids}}); 'ok'`);
  execFileSync("docker", ["exec", "OpenSignServer-container", "sh", "-c", `cd /usr/src/app/files/files && rm -f -- *_${FILE}`]);
  if (token) { try { admin("revoke", "tests"); } catch { /* already */ } }
  console.log("cleaned up the test draft, contact, file and tokens");
  const passed = results.filter((x) => x.ok).length;
  console.log(`\n${passed}/${results.length} passed`);
  process.exitCode = passed === results.length ? 0 : 1;
}
