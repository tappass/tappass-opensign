// TapPass Sign: a full signing round in a real browser, as a signer sees it.
//
// Runs against the local listener (http://127.0.0.1:3002); nothing goes through Cloudflare and no real
// mail is sent. The test signer has a fresh address at example.invalid on every run, and mail to .invalid
// addresses lands in the server's test outbox (hardening/mail-skin.mjs), where this test reads it.
//
// Steps: draft through the MCP (signer language nl) -> signing request mail through sendmailv3, as the
// web app sends it -> the mail is in TapPass style and Dutch, with a ?lng=nl link -> the signer opens the
// link: TapPass logo and name, no OpenSign, Dutch -> asks for the code -> code mail -> types the 6-digit
// code -> signs on the signing page -> the document is complete, with a signed PDF and certificate.
// Removes everything it made at the end.
//
//   node tappass/tests/browser-round.mjs [--shots <dir>]
//
// Needs: tests/node_modules/playwright-core (npm i in tests/) and Google Chrome.
import { Client } from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/index.js";
import { StdioClientTransport } from "../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/client/stdio.js";
import { chromium } from "playwright-core";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

const LOCAL = "http://127.0.0.1:3002";
const API = "http://127.0.0.1:3003/api/app";
const PUBLIC = "https://sign.tappass.ai";
const CHROME = process.env.CHROME || "/usr/bin/google-chrome";
const SHOTS = process.argv.includes("--shots") ? process.argv[process.argv.indexOf("--shots") + 1] : null;
const OUT = fs.mkdtempSync(path.join(os.tmpdir(), "tappass-browser-round-"));
const RUN = crypto.randomBytes(4).toString("hex");
const SIGNER = { name: "Thomas Reed", email: `browser-${RUN}@example.invalid`, language: "nl" };
const OWNER = fs.readFileSync(`${process.env.HOME}/.config/tappass-sign-mcp/session`, "utf8").trim();

const results = [];
const check = (name, ok, detail = "") => { results.push({ name, ok }); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`); return ok; };
const sh = (cmd, args) => execFileSync(cmd, args, { stdio: ["ignore", "pipe", "pipe"] }).toString().trim();
const mongo = (js) => sh("docker", ["exec", "mongo-container", "mongosh", "OpenSignDB", "--quiet", "--eval", js]);
const H = (token) => ({ "X-Parse-Application-Id": "opensign", "Content-Type": "application/json", ...(token ? { "X-Parse-Session-Token": token, sessiontoken: token } : {}) });
const rest = async (method, p, body, token) => { const r = await fetch(`${API}${p}`, { method, headers: H(token), body: body ? JSON.stringify(body) : undefined }); return { status: r.status, body: await r.json().catch(() => ({})) }; };
const fn = async (name, params, token) => { const r = await fetch(`${API}/functions/${name}`, { method: "POST", headers: H(token), body: JSON.stringify(params) }); return { status: r.status, ...(await r.json().catch(() => ({}))) }; };
const sleep = (ms) => new Promise((s) => setTimeout(s, ms));

// test outbox inside the server container
const OUTBOX = "/tmp/tappass-test-outbox";
function outbox(email) {
  const list = sh("docker", ["exec", "OpenSignServer-container", "sh", "-c", `ls ${OUTBOX} 2>/dev/null || true`]).split("\n").filter(Boolean).sort();
  const mails = [];
  for (const f of list) {
    const m = JSON.parse(sh("docker", ["exec", "OpenSignServer-container", "cat", `${OUTBOX}/${f}`]));
    if (m.to.includes(email)) mails.push({ file: f, ...m });
  }
  return mails;
}
async function waitMail(email, pred, label) {
  for (let i = 0; i < 30; i++) { const m = outbox(email).filter(pred); if (m.length) return m.at(-1); await sleep(1000); }
  throw new Error(`no ${label} mail in the test outbox`);
}
let shot = 0;
const snap = async (page, name) => { if (SHOTS) { fs.mkdirSync(SHOTS, { recursive: true }); await page.screenshot({ path: path.join(SHOTS, `${String(++shot).padStart(2, "0")}-${name}.png`), fullPage: true }); } };

let docId, contactId, browser, mcp, sigBox, widgets;
try {
  // 1. draft with one signer, placed field, marked sent without the app's own mails
  const PDF = path.join(OUT, "browser-test.pdf");
  fs.writeFileSync(PDF, execFileSync("docker", ["exec", "-w", "/usr/src/app", "OpenSignServer-container", "node", "--input-type=module", "-e",
    "import { PDFDocument, StandardFonts } from 'pdf-lib'; const d = await PDFDocument.create(); const p = d.addPage([595, 842]);" +
    " const f = await d.embedFont(StandardFonts.Helvetica); p.drawText('TapPass Sign browser round test (not a contract)', { x: 50, y: 780, size: 14, font: f });" +
    " p.drawText('Naam: Thomas Reed', { x: 56, y: 842 - 300, size: 10, font: f });" +
    " p.drawText('Handtekening: ______________________', { x: 56, y: 842 - 360, size: 10, font: f });" +
    " p.drawText('Datum: ______________', { x: 56, y: 842 - 382, size: 10, font: f });" +
    " process.stdout.write(Buffer.from(await d.save()));"]));
  mcp = new Client({ name: "browser-round", version: "1" });
  await mcp.connect(new StdioClientTransport({ command: process.execPath, args: [new URL("../mcp/server.mjs", import.meta.url).pathname], env: { ...process.env, OPENSIGN_API: API } }));
  const draft = JSON.parse((await mcp.callTool({ name: "create_draft_from_pdf", arguments: { file_path: PDF, title: `BROWSER ROUND TEST ${RUN} - delete me`, signers: [SIGNER], note: "Automated test" } })).content[0].text);
  docId = draft.id;
  check("MCP creates a draft for a Dutch-speaking test signer", !!docId && draft.signers[0]?.language === "nl", docId);
  check("MCP places the fields at the Handtekening label", draft.fields?.placed && /Handtekening/.test(draft.fields.signers?.[0]?.where || ""), JSON.stringify(draft.fields));
  const doc = (await rest("GET", `/classes/contracts_Document/${docId}?include=Signers`, null, OWNER)).body;
  const c = doc.Signers[0]; contactId = c.objectId;
  widgets = (doc.Placeholders || []).flatMap((p) => p.placeHolder.flatMap((pg) => pg.pos));
  sigBox = widgets.find((w) => w.type === "signature");
  check("the draft has a signature and a date field for the signer (no name field: the name is printed)",
    doc.Placeholders?.[0]?.signerObjId === c.objectId && !!sigBox && widgets.some((w) => w.type === "date") && !widgets.some((w) => w.type === "name"), widgets.map((w) => w.type).join(","));
  // send without the app's own mails, keeping the fields the MCP placed
  const put = await rest("PUT", `/classes/contracts_Document/${docId}`, { SignedUrl: doc.URL, IsSendMail: false, NotifyOnSignatures: false }, OWNER);
  check("owner sends the draft as placed", put.status === 200, `status ${put.status}`);

  // 2. the signing request, sent as the web app sends it (sendmailv3 with the sessionToken header)
  const link = `${PUBLIC}/login/${Buffer.from(`${docId}/${c.Email}/${c.objectId}`).toString("base64")}`;
  const sent = await fn("sendmailv3", { recipient: c.Email, subject: `A colleague has requested you to sign "${doc.Name}"`, from: "test",
    html: `<html><body><p>Please sign</p><a href="${link}">Sign here</a></body></html>` }, OWNER);
  check("sendmailv3 accepts the request from a logged-in sender", sent.status === 200, sent.error || "");
  const req = await waitMail(c.Email, (m) => /ondertekenen\?$/.test(m.subject), "request");
  check("request mail is in TapPass style and Dutch", req.html.includes("tappass-logo-full.png") && req.subject.startsWith("Wilt u") && !/opensign/i.test(req.html), req.subject);
  const url = (req.html.match(/href="(https:\/\/sign\.tappass\.ai\/login\/[^"]+)"/) || [])[1]?.replace(/&amp;/g, "&");
  check("its button links to the signing page in Dutch (?lng=nl)", !!url && url.endsWith("lng=nl"), url || "");

  // 3. the signer opens the link in a browser (served by the local listener; sign.tappass.ai calls are answered locally)
  browser = await chromium.launch({ executablePath: CHROME, headless: true, args: ["--no-sandbox"] });
  const ctx = await browser.newContext({ locale: "en-GB", viewport: { width: 1280, height: 900 } });
  const offsite = new Set();
  await ctx.route("**/*", async (route) => {
    const u = new URL(route.request().url());
    if (u.host === "127.0.0.1:3002") return route.continue();
    if (u.host === "sign.tappass.ai") return route.fulfill({ response: await route.fetch({ url: `${LOCAL}${u.pathname}${u.search}` }) });
    offsite.add(u.host); return route.abort();
  });
  const page = await ctx.newPage();
  const errors = []; page.on("pageerror", (e) => errors.push(e.message));
  const failed = [];
  page.on("response", (r) => { if (r.status() >= 400) failed.push(`${r.status()} ${r.url().slice(0, 120)}`); });
  page.on("requestfailed", (r) => failed.push(`failed ${r.url().slice(0, 120)} ${r.failure()?.errorText}`));
  await page.goto(url.replace(PUBLIC, LOCAL), { waitUntil: "networkidle" });
  await snap(page, "signer-login");
  const body = await page.locator("body").innerText();
  check("signer page shows no OpenSign name", !/opensign/i.test(body) && !/opensign/i.test(await page.title()), await page.title());
  check("signer page shows the TapPass logo", (await page.locator('img[src*="/brand/tappass"]').count()) > 0);
  check("signer page is in Dutch", /Verificatiecode aanvragen/.test(body));
  // AGPL-3.0 section 13: a link to the source code on every page, in the signer's language, not covered
  const sourceLink = () => page.evaluate(() => {
    const a = document.getElementById("tp-source"); if (!a) return null;
    const r = a.getBoundingClientRect();
    return { text: a.textContent, href: a.href, onTop: document.elementFromPoint(r.x + 3, r.y + 3) === a };
  });
  const srcOk = (s) => s?.text === "Broncode" && s.href === "https://github.com/tappass/tappass-opensign" && s.onTop;
  const src1 = await sourceLink();
  check("signer page links to the source code, in Dutch, not covered", srcOk(src1), JSON.stringify(src1));
  // icons: the app's Font Awesome classes draw with the free font served from this site (none blank)
  const icons = () => page.evaluate(async () => {
    await document.fonts.ready;
    const all = [...document.querySelectorAll('i[class*="fa-"]')];
    const blank = all.filter((i) => { const c = getComputedStyle(i, "::before").content; return !c || c === "none" || c === "normal" || c === '""'; });
    return { count: all.length, blank: blank.map((i) => i.className), font: document.fonts.check('900 16px "Font Awesome 6 Free"') };
  });
  const ic1 = await icons();
  check("signer page icons draw (icon font loaded, none blank)", ic1.font && ic1.blank.length === 0, JSON.stringify(ic1));

  // 4. the code
  await page.getByRole("button", { name: /Verificatiecode aanvragen/ }).click();
  const codeMail = await waitMail(c.Email, (m) => /code/i.test(m.subject) && !/ondertekenen/.test(m.subject), "code");
  const code = (codeMail.text.match(/\b(\d{6})\b/) || [])[1];
  check("code mail is Dutch with a 6-digit code", !!code && codeMail.subject === "Uw TapPass Sign-code", codeMail.subject);
  await page.waitForSelector('input[type="tel"], input[autocomplete="one-time-code"], input[inputmode="numeric"]');
  await snap(page, "code-box");
  const box = page.locator('input[type="tel"], input[autocomplete="one-time-code"], input[inputmode="numeric"]').first();
  await box.fill(code);
  check("the code box takes all 6 digits", (await box.inputValue()) === code);
  await box.press("Enter");
  await page.waitForURL(/recipientSignPdf|\/load\//, { timeout: 30000 });
  await page.waitForLoadState("networkidle");
  await sleep(2000);
  await snap(page, "signing-page");
  check("signing page shows no OpenSign name", !/opensign/i.test(await page.locator("body").innerText()));
  const src2 = await sourceLink();
  check("signing page links to the source code, not covered", srcOk(src2), JSON.stringify(src2));
  const ic2 = await icons();
  check("signing page icons draw", ic2.font && ic2.count > 0 && ic2.blank.length === 0, JSON.stringify(ic2));
  if (SHOTS) { // the same page on a phone, for the screenshots only
    await page.setViewportSize({ width: 390, height: 844 }); await sleep(1200); await snap(page, "signing-page-phone");
    await page.setViewportSize({ width: 1280, height: 900 }); await sleep(1200);
  }

  // 5. sign: agree to electronic signing, open the signature field, type a signature, save, finish
  await page.getByRole("button", { name: /Ik bevestig en ga akkoord/ }).click();
  await sleep(800);
  await snap(page, "fields-before-signing");
  await page.getByText(/^signature(-[\w-]+)?$/).first().click();
  await sleep(1200);
  await snap(page, "signature-pad");
  const pad = await page.locator("canvas:visible").last().boundingBox();
  check("the signature pad opens", !!pad);
  await page.mouse.move(pad.x + 40, pad.y + pad.height * 0.6); await page.mouse.down();
  for (let i = 1; i <= 24; i++) await page.mouse.move(pad.x + 40 + i * 12, pad.y + pad.height * (0.6 - 0.25 * Math.sin(i / 3)), { steps: 2 });
  await page.mouse.up();
  // the dialog walks through the signer's fields (signature, then date) with "Volgend veld", and ends with "Klaar"
  for (let step = 0; step < 6; step++) {
    const done = page.getByRole("button", { name: "Klaar" });
    if (await done.isVisible()) { await done.click(); break; }
    await page.getByRole("button", { name: "Volgend veld" }).click();
    await sleep(900);
    await snap(page, `next-field-${step + 1}`);
  }
  await sleep(800);
  // after the last field the app asks to finish in a dialog; otherwise use the toolbar button
  const inDialog = page.locator("#selectSignerModal").getByRole("button", { name: "Voltooien" });
  await snap(page, "finish-dialog");
  await ((await inDialog.isVisible()) ? inDialog : page.getByRole("button", { name: "Voltooien" }).first()).click();
  await sleep(4000);
  await snap(page, "after-finish");
  const doneText = await page.locator("body").innerText();
  check("signer sees the Dutch confirmation", /succesvol ondertekend/.test(doneText), doneText.split("\n").find((l) => /ondertekend/.test(l)) || "");
  // one PDF: the download dialog offers only the PDF (no "PDF + certificaat" zip). Opened and closed, nothing downloaded.
  await page.getByRole("button", { name: /^Downloaden$/ }).first().click();
  const dialog = page.locator("dialog[open], .op-modal-open, [role=dialog]").filter({ hasText: "Bestanden downloaden" }).last();
  await dialog.waitFor({ timeout: 10000 }).catch(() => {});
  await sleep(1000); // the dialog fades in
  await snap(page, "download-dialog");
  const opts = await dialog.locator('input[type="radio"]').count();
  const picked = opts === 1 && await dialog.locator('input[type="radio"]').first().isChecked();
  const dlgText = (await dialog.innerText().catch(() => "")).replace(/\s+/g, " ");
  check("download dialog offers only the PDF", picked && /PDF downloaden/.test(dlgText) && !/certificaat/i.test(dlgText), `${opts} option(s)${picked ? ", selected" : ""}: ${dlgText.slice(0, 120)}`);
  await page.keyboard.press("Escape");
  await sleep(500);

  // 6. the server side: completed, signed PDF and certificate with a digital signature
  let fin;
  for (let i = 0; i < 30; i++) { fin = (await rest("GET", `/classes/contracts_Document/${docId}`, null, OWNER)).body; if (fin.CertificateUrl) break; await sleep(1000); }
  check("document is completed", fin.IsCompleted === true);
  // the owner downloads it as the web app does, through Caddy and the API guard (LOCAL, not API): baseUrl ends
  // in "/" and the app adds "/functions/getsignedurl"
  const gsu = await fetch(`${LOCAL}/api/app//functions/getsignedurl`, { method: "POST", headers: H(OWNER), body: JSON.stringify({ url: fin.SignedUrl, docId, templateId: "" }) });
  const gsuUrl = (await gsu.json().catch(() => ({}))).result;
  const dl = gsuUrl ? await fetch(gsuUrl.replace(PUBLIC, LOCAL)) : null;
  const dlBytes = dl ? Buffer.from(await dl.arrayBuffer()) : Buffer.alloc(0);
  check("owner can download the signed PDF (getsignedurl with the app's double slash)",
    gsu.status === 200 && dl?.status === 200 && dlBytes.toString("latin1", 0, 5) === "%PDF-", `getsignedurl ${gsu.status}, file ${dl?.status}, ${dlBytes.length} bytes`);
  // one PDF (hardening patch one-pdf-with-certificate): the 1-page test document is followed by the completion
  // certificate, all under one digital signature; the separate certificate prints the sha256 of exactly this PDF
  if (dlBytes.length) {
    const one = path.join(OUT, "one.pdf");
    fs.writeFileSync(one, dlBytes);
    const pages = Number((execFileSync("pdfinfo", [one]).toString().match(/^Pages:\s+(\d+)/m) || [])[1] || 0);
    const page1 = execFileSync("pdftotext", ["-f", "1", "-l", "1", one, "-"]).toString();
    const rest = pages > 1 ? execFileSync("pdftotext", ["-f", "2", one, "-"]).toString() : "";
    const sigs = (dlBytes.toString("latin1").match(/\/adbe\.pkcs7\.detached/g) || []).length;
    check("signed PDF ends with the completion certificate, under one digital signature",
      pages >= 2 && !/Certificate of Completion/.test(page1) && /Certificate of Completion/.test(rest) && rest.includes(SIGNER.name) && sigs === 1,
      `${pages} pages, ${sigs} signature(s)`);
    const certName = fin.CertificateUrl ? new URL(fin.CertificateUrl).pathname.split("/").pop() : "";
    const certTxt = /^[a-zA-Z0-9._-]+$/.test(certName)
      ? execFileSync("pdftotext", ["-", "-"], { input: execFileSync("docker", ["exec", "OpenSignServer-container", "cat", `/usr/src/app/files/files/${certName}`], { maxBuffer: 64 << 20 }) }).toString() : "";
    const sha = crypto.createHash("sha256").update(dlBytes).digest("hex");
    check("the separate certificate prints the sha256 of that one PDF", certTxt.replace(/\s+/g, "").includes(sha), sha.slice(0, 16));
  }
  for (const [which, u] of [["signed PDF", fin.SignedUrl], ["certificate", fin.CertificateUrl]]) {
    const name = u ? new URL(u).pathname.split("/").pop() : "";
    const bytes = name && /^[a-zA-Z0-9._-]+$/.test(name)
      ? execFileSync("docker", ["exec", "OpenSignServer-container", "cat", `/usr/src/app/files/files/${name}`], { maxBuffer: 64 << 20 }) : Buffer.alloc(0);
    const latin = bytes.toString("latin1");
    check(`${which} carries a digital signature`, latin.includes("/ByteRange") && latin.includes("/adbe.pkcs7.detached"), name);
    if (which === "signed PDF" && bytes.length && sigBox) {
      // the drawn signature is inside the field the MCP placed (render at 72 dpi: 1 pixel = 1 point), and nowhere below it
      fs.writeFileSync(path.join(OUT, "signed.pdf"), bytes);
      execFileSync("pdftoppm", ["-gray", "-r", "72", "-f", "1", "-l", "1", "-singlefile", path.join(OUT, "signed.pdf"), path.join(OUT, "signed")]);
      const pgm = fs.readFileSync(path.join(OUT, "signed.pgm"));
      const [, w, h] = pgm.toString("latin1", 0, 40).match(/^P5\s+(\d+)\s+(\d+)\s+255\s/).map(Number);
      const data = pgm.subarray(pgm.length - w * h);
      const ink = (x0, y0, bw, bh) => { let n = 0; for (let y = Math.max(0, Math.floor(y0)); y < Math.min(h, y0 + bh); y++) for (let x = Math.max(0, Math.floor(x0)); x < Math.min(w, x0 + bw); x++) if (data[y * w + x] < 128) n++; return n; };
      const inside = ink(sigBox.xPosition, sigBox.yPosition, sigBox.Width, sigBox.Height);
      const below = ink(sigBox.xPosition, sigBox.yPosition + 120, sigBox.Width, sigBox.Height);
      check("the signature is drawn inside the placed field on the signed PDF", inside > 40 && below === 0, `ink inside ${inside}, below ${below}`);
      const dateBox = widgets.find((w) => w.type === "date");
      const txt = execFileSync("pdftotext", ["-layout", path.join(OUT, "signed.pdf"), "-"]).toString();
      const today = new Date().toLocaleDateString("en-GB", { timeZone: "Europe/Brussels" });
      check("the signing date is filled in next to Datum", new RegExp(`Datum:\\s+_*\\s*${today.replace(/\//g, "\\/")}`).test(txt) || (txt.includes(today) && ink(dateBox.xPosition, dateBox.yPosition, dateBox.Width, dateBox.Height) > 20), today);
      if (SHOTS) fs.copyFileSync(path.join(OUT, "signed.pdf"), path.join(SHOTS, "signed.pdf"));
    }
  }
  // --filing: file this one-PDF document in a test folder in real Drive (tests/filing-round.mjs, trashed after)
  if (process.argv.includes("--filing") && fin?.IsCompleted) {
    let out = "";
    try { out = execFileSync(process.execPath, [new URL("filing-round.mjs", import.meta.url).pathname, docId], { env: process.env, stdio: ["ignore", "pipe", "pipe"] }).toString(); }
    catch (e) { out = (e.stdout?.toString() || "") + (e.stderr?.toString() || e.message); }
    check("Drive filing files the one PDF alone", /only the signed PDF/.test(out) && /\n(\d+)\/\1 passed/.test(out), out.trim().split("\n").filter((l) => /FAIL|passed|only the signed/.test(l)).join(" | "));
  }
  check("no request left the local site", offsite.size === 0, [...offsite].join(", "));
  check("no page errors", errors.length === 0, errors.slice(0, 2).join(" | "));
  check("no failed requests", failed.length === 0, failed.slice(0, 2).join(" | "));
} catch (e) {
  check("browser round ran to the end", false, e.message);
} finally {
  await browser?.close().catch(() => {});
  await mcp?.close().catch(() => {});
  // clean up: document, contact and its account, sessions, files, test outbox mails of this run
  if (docId) {
    const fin = (await rest("GET", `/classes/contracts_Document/${docId}`, null, OWNER)).body;
    const files = [fin?.URL, fin?.SignedUrl, fin?.CertificateUrl].filter(Boolean).map((u) => new URL(u).pathname.split("/").pop());
    mongo(`const U=db.getCollection("_User"), S=db.getCollection("_Session");
const ids=U.find({email:${JSON.stringify(SIGNER.email)}}).toArray().map(u=>u._id);
db.contracts_Document.deleteOne({_id:${JSON.stringify(docId)}});
db.contracts_Contactbook.deleteMany({Email:${JSON.stringify(SIGNER.email)}});
S.deleteMany({_p_user:{$in:ids.map(i=>"_User$"+i)}}); U.deleteMany({_id:{$in:ids}});
db.defaultdata_Otp.deleteMany({Email:${JSON.stringify(SIGNER.email)}});
db.getCollection("opensign.emailOtp").deleteMany({_id:${JSON.stringify(SIGNER.email)}});
db.partners_DataFiles.deleteMany({FileUrl:{$regex:${JSON.stringify(["_browser-test\\.pdf", ...files.map((f) => f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))].join("|"))}}}); 'ok'`);
    execFileSync("docker", ["exec", "OpenSignServer-container", "sh", "-c",
      `cd /usr/src/app/files/files && rm -f -- *_browser-test.pdf ${files.filter((f) => /^[a-zA-Z0-9._-]+$/.test(f)).join(" ")}; grep -l ${JSON.stringify(SIGNER.email)} ${OUTBOX}/*.json 2>/dev/null | xargs -r rm -f`]);
    console.log("cleaned up the test document, signer, sessions, files and test mails");
  }
  fs.rmSync(OUT, { recursive: true, force: true });
  const passed = results.filter((x) => x.ok).length;
  console.log(`\n${passed}/${results.length} passed`);
  process.exitCode = passed === results.length ? 0 : 1;
}
