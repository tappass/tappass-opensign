// TapPass Sign: the Drive filing (filing/file-signed.mjs) against real Google Drive, without touching the
// Contracts folder: a test folder is made in My Drive, one completed document is filed into it (FILING_ONLY),
// the files are compared with the server's, a second run must add nothing, and the test folder goes to the
// Drive trash at the end.
//
//   node tappass/tests/filing-round.mjs [docId]
//
// docId: a completed document to file (default: the newest completed document).

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import { gogEnv, hasCertificatePages } from "../filing/file-signed.mjs";
import os from "node:os";
import path from "node:path";

const HOME = os.homedir();
const NODE = process.execPath;
const SCRIPT = new URL("../filing/file-signed.mjs", import.meta.url).pathname;
// FILING_DIR: the folder with config.json (the ops checkout); only drive_account and gog_env_file are used here
const cfg = JSON.parse(fs.readFileSync(path.join(process.env.FILING_DIR || path.dirname(SCRIPT), "config.json"), "utf8"));
const results = [];
const check = (name, ok, detail = "") => { results.push(ok); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`); return ok; };
const env = { ...process.env, ...gogEnv(cfg) };
const gog = (...a) => JSON.parse(execFileSync(path.join(HOME, ".local/bin/gog"), ["-a", cfg.drive_account, "--json", "--no-input", ...a], { env, stdio: ["ignore", "pipe", "pipe"] }).toString());
const mongo = (js) => execFileSync("docker", ["exec", "mongo-container", "mongosh", "OpenSignDB", "--quiet", "--eval", js]).toString().trim();
const children = (id) => gog("drive", "search", `'${id}' in parents and trashed = false`, "--raw-query", "--max", "100").files || [];

const docId = process.argv[2] || mongo(`db.contracts_Document.find({IsCompleted:true,CertificateUrl:{$exists:true}}).sort({_updated_at:-1}).limit(1).toArray()[0]._id`);
const doc = JSON.parse(mongo(`JSON.stringify(db.contracts_Document.findOne({_id:${JSON.stringify(docId)}},{Name:1,SignedUrl:1,CertificateUrl:1}))`));
const serverFile = (url) => execFileSync("docker", ["exec", "OpenSignServer-container", "cat", `/usr/src/app/files/files/${new URL(url).pathname.split("/").pop()}`], { maxBuffer: 64 << 20 });
// since the one-PDF patch the signed PDF ends with the certificate and is filed alone; older documents get two files
const onePdf = hasCertificatePages(execFileSync("pdftotext", ["-q", "-", "-"], { input: serverFile(doc.SignedUrl) }).toString());
const expected = onePdf ? 1 : 2;
const size = (url) => Number(execFileSync("docker", ["exec", "OpenSignServer-container", "stat", "-c", "%s", `/usr/src/app/files/files/${new URL(url).pathname.split("/").pop()}`]).toString().trim());
const STATE = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "filing-round-")), "state.json");
let root;
try {
  root = gog("drive", "mkdir", `TapPass Sign filing test ${crypto.randomBytes(3).toString("hex")} - delete me`).folder.id;
  check("test folder made in My Drive", !!root);
  const run = () => execFileSync(NODE, [SCRIPT], { env: { ...env, FILING_ROOT: root, FILING_STATE: STATE, FILING_ONLY: docId }, stdio: ["ignore", "pipe", "pipe"] }).toString();
  const first = run();
  check("the script files the document", /filed /.test(first), first.trim().split("\n").pop());
  const sub = children(root);
  check("one counterparty folder was made", sub.length === 1 && sub[0].mimeType === "application/vnd.google-apps.folder", sub.map((f) => f.name).join(", "));
  const files = sub[0] ? children(sub[0].id) : [];
  const signed = files.find((f) => / - signed \d{4}-\d{2}-\d{2}\.pdf$/.test(f.name));
  const cert = files.find((f) => / - certificate \d{4}-\d{2}-\d{2}\.pdf$/.test(f.name));
  check(onePdf ? "only the signed PDF (with its certificate pages) is in it, named after the document" : "signed PDF and certificate are in it, named after the document",
    !!signed && (onePdf ? !cert && files.length === 1 : !!cert) && signed.name.startsWith(doc.Name.slice(0, 20)), files.map((f) => f.name).join(" | "));
  const meta = (id) => gog("drive", "get", id, "--fields", "size,mimeType").file;
  check("the signed PDF in Drive is the server's file, byte for byte in size", signed && Number(meta(signed.id).size) === size(doc.SignedUrl));
  if (!onePdf) check("the certificate in Drive is the server's file, byte for byte in size", cert && Number(meta(cert.id).size) === size(doc.CertificateUrl));
  run();
  check("a second run adds nothing (state)", children(sub[0].id).length === expected);
  fs.rmSync(STATE);
  const third = run();
  check("without the state file it still adds no duplicates (names already there)", children(sub[0].id).length === expected && /filed /.test(third));
  const st = JSON.parse(fs.readFileSync(STATE, "utf8"));
  check("state file is private (600)", (fs.statSync(STATE).mode & 0o777) === 0o600 && !!st.filed[docId]);
} catch (e) {
  check("filing round ran to the end", false, (e.stderr?.toString() || e.message).split("\n")[0]);
} finally {
  if (root) { try { gog("drive", "delete", root, "--force"); console.log("moved the test folder to the Drive trash"); } catch (e) { console.log(`could not trash the test folder ${root}: ${e.stderr?.toString().trim()}`); } }
  fs.rmSync(path.dirname(STATE), { recursive: true, force: true });
  console.log(`\n${results.filter(Boolean).length}/${results.length} passed`);
  process.exitCode = results.every(Boolean) ? 0 : 1;
}
