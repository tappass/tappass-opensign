// TapPass Sign: full signer round against the local listener, without sending any mail.
// Test signers use example.invalid; their login codes are written straight into the database.
// Checks: MCP draft, code login (wrong / right / reused / expired), signing only as yourself,
// completion, and that the signed PDF and certificate carry a digital signature.
// Removes everything it made at the end (document, contacts, signer accounts, sessions, files).
//
//   node tappass/tests/signer-round.mjs
import { Client } from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";
import { StdioClientTransport } from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/stdio.js";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import crypto from "node:crypto";

const API = "http://127.0.0.1:3003/api/app";
import os from "node:os";
import path from "node:path";
const OUT = fs.mkdtempSync(path.join(os.tmpdir(), "opensign-signer-round-"));
const PDF = path.join(OUT, "signer-test.pdf");
fs.writeFileSync(PDF, execFileSync("docker", ["exec", "-w", "/usr/src/app", "OpenSignServer-container", "node", "--input-type=module", "-e",
  "import { PDFDocument, StandardFonts } from 'pdf-lib'; const d = await PDFDocument.create(); const p = d.addPage([595, 842]);" +
  " const f = await d.embedFont(StandardFonts.Helvetica); p.drawText('TapPass Sign signer round test (not a contract)', { x: 50, y: 780, size: 14, font: f });" +
  " process.stdout.write(Buffer.from(await d.save()));"]));
const OWNER = fs.readFileSync(`${process.env.HOME}/.config/tappass-sign-mcp/session`, "utf8").trim();
const A = { name: "Test Signer A", email: "signer-a@example.invalid" };
const B = { name: "Test Signer B", email: "signer-b@example.invalid" };
const results = [];
const check = (name, ok, detail = "") => { results.push({ name, ok }); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`); };
const mongo = (js) => execFileSync("docker", ["exec", "mongo-container", "mongosh", "OpenSignDB", "--quiet", "--eval", js]).toString().trim();
const H = (token) => ({ "X-Parse-Application-Id": "opensign", "Content-Type": "application/json", ...(token ? { "X-Parse-Session-Token": token, sessiontoken: token } : {}) });
async function fn(name, params, token) {
  const r = await fetch(`${API}/functions/${name}`, { method: "POST", headers: H(token), body: JSON.stringify(params) });
  const j = await r.json().catch(() => ({}));
  return { status: r.status, ...j };
}
async function rest(method, path, body, token) {
  const r = await fetch(`${API}${path}`, { method, headers: H(token), body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}
// OpenSign 3.3.1 keeps codes in the private collection "opensign.emailOtp" (cloud/parsefunction/emailOtp.js).
const setOtp = (email, code, ageMin = 0) => mongo(
  `const c=db.getCollection("opensign.emailOtp"); c.deleteMany({_id:${JSON.stringify(email.toLowerCase())}});` +
  `c.insertOne({_id:${JSON.stringify(email.toLowerCase())},email:${JSON.stringify(email)},code:${code},` +
  `expiresAt:new Date(Date.now()+(15-${ageMin})*60000),attempts:0,revision:${JSON.stringify(crypto.randomUUID())}}); 'ok'`);
const since = new Date().toISOString();

// 1. owner prepares the draft through the MCP
const t = new StdioClientTransport({ command: process.execPath, args: [new URL("../mcp/server.mjs", import.meta.url).pathname], env: { ...process.env, OPENSIGN_API: API } });
const mcp = new Client({ name: "signer-round", version: "1" }); await mcp.connect(t);
const draft = JSON.parse((await mcp.callTool({ name: "create_draft_from_pdf", arguments: {
  file_path: PDF, title: "SIGNER ROUND TEST - delete me", signers: [A, B], note: "Automated test, no mail" } })).content[0].text);
const docId = draft.id;
check("MCP creates the draft with two new test signers, fields placed", !!docId && draft.signers.length === 2 && draft.fields?.placed === true, docId);

// 2. owner places one signature field per signer and marks it sent (no mail: IsSendMail false)
const doc = (await rest("GET", `/classes/contracts_Document/${docId}?include=Signers`, null, OWNER)).body;
const [ca, cb] = ["signer-a@example.invalid", "signer-b@example.invalid"].map((e) => doc.Signers.find((s) => s.Email === e));
const ph = (c, i) => ({ Id: String(i + 1), Role: `Signer ${i + 1}`, email: c.Email, blockColor: "#93a3db", signerObjId: c.objectId,
  signerPtr: { __type: "Pointer", className: "contracts_Contactbook", objectId: c.objectId },
  placeHolder: [{ pageNumber: 1, pos: [{ key: 100 + i, type: "signature", xPosition: 50 + 250 * i, yPosition: 650, Width: 150, Height: 60, scale: 1, isStamp: false, zIndex: 1, options: { name: "signature", status: "required" } }] }] });
const sent = await rest("PUT", `/classes/contracts_Document/${docId}`, {
  Placeholders: [ph(ca, 0), ph(cb, 1)], SignedUrl: doc.URL, IsSendMail: false, NotifyOnSignatures: false,
}, OWNER);
check("owner can place fields and send (without mail)", sent.status === 200, `status ${sent.status}`);
const after = (await rest("GET", `/classes/contracts_Document/${docId}`, null, OWNER)).body;
check("document needs the emailed code (IsEnableOTP)", after.IsEnableOTP === true);
check("signer contacts have a login account", !!ca.UserId?.objectId && !!cb.UserId?.objectId);

// 3. without a login nothing works
check("getDocument without login is refused", !(await fn("getDocument", { docId })).result?.objectId);
const pdf64 = fs.readFileSync(PDF).toString("base64");
const anon = await fn("signPdf", { docId, userId: ca.objectId, pdfFile: pdf64 });
check("signPdf without login is refused", !!anon.error, anon.error);

// 4. login codes
setOtp(A.email, 482913);
let r = await fn("AuthLoginAsMail", { email: A.email, otp: "111111" });
check("a wrong code is refused", !r.result?.sessionToken, r.error);
r = await fn("AuthLoginAsMail", { email: A.email, otp: "482913" });
const tokA = r.result?.sessionToken;
check("the right code logs signer A in", !!tokA);
r = await fn("AuthLoginAsMail", { email: A.email, otp: "482913" });
check("the same code does not work twice", !r.result?.sessionToken, r.error);
setOtp(B.email, 739201, 16);
r = await fn("AuthLoginAsMail", { email: B.email, otp: "739201" });
check("a code older than 15 minutes is refused", !r.result?.sessionToken, r.error);
setOtp(B.email, 739202);
r = await fn("AuthLoginAsMail", { email: B.email, otp: "739202" });
const tokB = r.result?.sessionToken;
check("a fresh code logs signer B in", !!tokB);

// 5. signing
const g = await fn("getDocument", { docId }, tokA);
check("signer A can open the document", g.result?.objectId === docId || g.objectId === docId || !!g.result?.Name, g.error || "");
const forged = await fn("signPdf", { docId, userId: cb.objectId, pdfFile: pdf64 }, tokA);
check("signer A cannot sign for signer B", !!forged.error, forged.error);
const ownerForge = await fn("signPdf", { docId, userId: ca.objectId, pdfFile: pdf64 }, OWNER);
check("the owner cannot sign for signer A", !!ownerForge.error, ownerForge.error);
const sA = await fn("signPdf", { docId, userId: ca.objectId, pdfFile: pdf64 }, tokA);
check("signer A signs", sA.result?.status === "success", sA.error || "");
const mid = (await rest("GET", `/classes/contracts_Document/${docId}`, null, OWNER)).body;
check("document is not complete after one of two", mid.IsCompleted !== true);
const open = JSON.parse((await mcp.callTool({ name: "signing_status", arguments: { search: "SIGNER ROUND TEST" } })).content[0].text);
const row = open.documents?.find((d) => d.id === docId);
check("signing_status: A has signed, B is still waiting", !!row && row.signed.some((x) => x.email === A.email) && row.waiting_for.some((x) => x.email === B.email) && !row.waiting_for.some((x) => x.email === A.email) && row.days_waiting === 0,
  JSON.stringify(row && { signed: row.signed.map((x) => x.email), waiting: row.waiting_for.map((x) => x.email), days: row.days_waiting }));
const sB = await fn("signPdf", { docId, userId: cb.objectId, pdfFile: pdf64 }, tokB);
check("signer B signs", sB.result?.status === "success", sB.error || "");

// 6. completion, signed PDF and certificate
let fin;
for (let i = 0; i < 20; i++) { fin = (await rest("GET", `/classes/contracts_Document/${docId}`, null, OWNER)).body; if (fin.CertificateUrl) break; await new Promise((s) => setTimeout(s, 1000)); }
check("document is completed", fin.IsCompleted === true);
check("completion certificate is made", !!fin.CertificateUrl);
const st = JSON.parse((await mcp.callTool({ name: "get_document", arguments: { id: docId } })).content[0].text);
check("MCP reports it completed with both signed", st.status === "completed" && st.signers.every((s) => s.status === "signed"), JSON.stringify(st.signers.map((s) => s.status)));
for (const which of ["signed", "certificate"]) {
  const d = JSON.parse((await mcp.callTool({ name: "download_document", arguments: { id: docId, which, directory: OUT } })).content[0].text);
  const bytes = d.saved ? fs.readFileSync(d.saved) : Buffer.alloc(0);
  const s = bytes.toString("latin1");
  check(`${which} PDF carries a digital signature`, s.includes("/ByteRange") && s.includes("/adbe.pkcs7.detached"), d.saved || d.error);
  // KEEP_PDFS=<folder> keeps a copy of the signed PDF and the certificate, to look at them.
  if (process.env.KEEP_PDFS && d.saved) { fs.mkdirSync(process.env.KEEP_PDFS, { recursive: true }); fs.copyFileSync(d.saved, `${process.env.KEEP_PDFS}/${which}.pdf`); }
}
await mcp.close();

// 6b. a new draft from the web app (createdocumentfromapp, no signers yet) is its owner's from the start,
// so the draft page can open it (getDocument refuses a document with OTP on and no ACL)
const ownerId = (await rest("GET", "/users/me", null, OWNER)).body.objectId;
const app = await fn("createdocumentfromapp", { document: { Name: "SIGNER ROUND TEST app draft - delete me", URL: doc.URL, IsSendMail: false } }, OWNER);
const appId = app.result?.objectId;
const appAcl = appId ? JSON.parse(mongo(`JSON.stringify(db.contracts_Document.findOne({_id:${JSON.stringify(appId)}},{_acl:1})?._acl||null)`)) : null;
check("a new web-app draft without signers belongs to its owner only", !!appAcl && Object.keys(appAcl).join() === ownerId && appAcl[ownerId].r && appAcl[ownerId].w, JSON.stringify(appAcl && Object.keys(appAcl).length));
const appGet = await fn("getDocument", { docId: appId }, OWNER);
check("the owner can open the new draft", (appGet.result?.objectId || appGet.objectId) === appId, appGet.result?.error || appGet.error || "");
check("nobody else can open the new draft", !(await fn("getDocument", { docId: appId }, tokA)).result?.objectId);
const rec = await fn("recreatedoc", { docId }, tokA);
check("a signer cannot re-create the owner's document", !rec.result?.objectId, rec.error);

// 7. no mail may have been sent during the test
const logs = execFileSync("docker", ["logs", "--since", since, "OpenSignServer-container"], { stdio: ["ignore", "pipe", "pipe"] });
const mailLines = (logs.toString() + "").split("\n").filter((l) => /mail|smtp/i.test(l) && !/don't send mail/.test(l));
check("no mail was sent", mailLines.length === 0, mailLines.slice(0, 2).join(" | "));

// 8. clean up everything the test made
const files = [fin?.URL, fin?.SignedUrl, fin?.CertificateUrl].filter(Boolean).map((u) => new URL(u).pathname.split("/").pop());
mongo(`const U=db.getCollection("_User"), S=db.getCollection("_Session");
const ids=U.find({email:{$in:${JSON.stringify([A.email, B.email])}}}).toArray().map(u=>u._id);
db.contracts_Document.deleteMany({_id:{$in:${JSON.stringify([docId, appId, rec.result?.objectId].filter(Boolean))}}});
db.contracts_Contactbook.deleteMany({_id:{$in:${JSON.stringify([ca.objectId, cb.objectId])}}});
S.deleteMany({_p_user:{$in:ids.map(i=>"_User$"+i)}}); U.deleteMany({_id:{$in:ids}});
db.defaultdata_Otp.deleteMany({Email:/@example\\.invalid$/});
db.getCollection("opensign.emailOtp").deleteMany({_id:/@example\\.invalid$/});
db.partners_DataFiles.deleteMany({FileUrl:{$regex:${JSON.stringify(["signer_round_test", "_signer-test\\.pdf", ...files.map((f) => f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))].join("|"))}}}); 'ok'`);
execFileSync("docker", ["exec", "OpenSignServer-container", "sh", "-c",
  `cd /usr/src/app/files/files && rm -f -- *signer_round_test* *_signer-test.pdf ${files.filter((f) => /^[a-zA-Z0-9._-]+$/.test(f)).join(" ")}`]);
fs.rmSync(OUT, { recursive: true, force: true });
console.log("cleaned up the test document, signers, sessions and files");
const passed = results.filter((x) => x.ok).length;
console.log(`\n${passed}/${results.length} passed`);
process.exit(passed === results.length ? 0 : 1);
