// TapPass Sign: file completed documents in Google Drive.
//
// Every 10 minutes (systemd user timer opensign-filing.timer) this looks for documents that were completed and
// are not filed yet, and puts the signed PDF (with the completion certificate as its last pages) in
//   Legal and Compliance / Contracting / Contracts / <counterparty>/
// The counterparty is the first signer outside TapPass: their company in the contact book, else the name of their
// email domain matched to an existing folder (acme.be -> "Acme"), else a new folder with that name; people on a
// free mail domain (gmail.com ...) get a folder with their own name. Documents with only TapPass signers go to
// "TapPass internal".
//
// Skipped: documents created before "since" in config.json, documents not created by someone at an owner domain,
// test documents (a signer at .invalid or example.*). Nothing in Drive or OpenSign is ever deleted or changed;
// the script only adds files and folders.
//
// Settings and memory live outside this repo, in FILING_DIR (default: this folder): config.json (see
// config.example.json) and state.json (the filed documents, mode 600).
//
//   node tappass/filing/file-signed.mjs [--dry-run]
//
// Test hooks (tests/filing-round.mjs): FILING_ROOT (another Drive folder), FILING_STATE (another state file),
// FILING_ONLY=<docId> (only this document, test rules off).

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = process.env.FILING_DIR || path.dirname(fileURLToPath(import.meta.url));
const GOG = process.env.GOG_BIN || path.join(os.homedir(), ".local/bin/gog");
const FREE_MAIL = new Set(["gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com", "me.com",
  "yahoo.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net", "telenet.be", "skynet.be", "proximus.be", "hotmail.be", "live.be", "outlook.be"]);

// ---- pure helpers (tested in tests/filing-unit.mjs) ----------------------------------------------------------

export const norm = (s) => (s || "").toLowerCase().normalize("NFKD").replace(/[̀-ͯ]/g, "").replace(/[^a-z0-9]+/g, "");
const domainOf = (email) => (email || "").toLowerCase().split("@")[1] || "";
const titleCase = (s) => s.replace(/(^|[\s-])(\p{L})/gu, (m, a, b) => a + b.toUpperCase());

export function isTestDocument(signers) {
  return signers.some((s) => /\.invalid$/i.test(domainOf(s.email)) || /^example\.(com|org|net)$|\.example$/i.test(domainOf(s.email)));
}

/**
 * The folder for a document: { name, existingId|null, reason }.
 * @param {{name:string,email:string,company?:string}[]} signers
 * @param {{id:string,name:string}[]} folders  subfolders of the Contracts folder
 */
export function counterpartyFolder(signers, folders, cfg) {
  const internal = new Set(cfg.internal_domains.map((d) => d.toLowerCase()));
  const ext = signers.find((s) => !internal.has(domainOf(s.email)));
  if (!ext) return pick(cfg.internal_folder, folders, "only TapPass signers");
  if (ext.company && ext.company.trim()) return pick(ext.company.trim(), folders, `company of ${ext.email}`);
  const domain = domainOf(ext.email);
  if (FREE_MAIL.has(domain)) return pick(ext.name?.trim() || ext.email, folders, `${ext.email} uses a personal mail address`);
  // the company part of the domain: acme.be -> acme, acme.co.uk -> acme
  const parts = domain.split(".");
  const label = (parts.length >= 3 && /^(co|com|org|net|ac|gov|edu|ltd|plc)$/.test(parts.at(-2)) ? parts.at(-3) : parts.at(-2)) || domain;
  // an existing folder whose name matches the domain ("Northwind Packaging" for northwindpackaging.com)
  const n = norm(label);
  const hit = folders.find((f) => norm(f.name) === n) || (n.length >= 4 && folders.find((f) => norm(f.name).length >= 4 && (norm(f.name).startsWith(n) || n.startsWith(norm(f.name)))));
  if (hit) return { name: hit.name, existingId: hit.id, reason: `domain ${domain}` };
  return { name: titleCase(label), existingId: null, reason: `domain ${domain} (new folder)` };
}

function pick(name, folders, reason) {
  const hit = folders.find((f) => norm(f.name) === norm(name));
  return hit ? { name: hit.name, existingId: hit.id, reason } : { name, existingId: null, reason: `${reason} (new folder)` };
}

// Since 8 December 2026 the signed PDF ends with the completion certificate (hardening patch
// one-pdf-with-certificate): then only that one PDF is filed. Older documents get the separate certificate too.
export function hasCertificatePages(text) {
  return /Certificate of Completion/.test(text) && /Document Id\s*:/.test(text) && /Completed on\s*:/.test(text);
}

export function fileNames(docName, completedOn) {
  const base = (docName || "Document").replace(/[\\/:*?"<>|\u0000-\u001f]+/g, " ").replace(/\s+/g, " ").trim().slice(0, 150) || "Document";
  return { signed: `${base} - signed ${completedOn}.pdf`, certificate: `${base} - certificate ${completedOn}.pdf` };
}

// ---- side effects ---------------------------------------------------------------------------------------------

export function gogEnv(cfg) {
  if (process.env.GOG_KEYRING_PASSWORD) return {};
  // gog's Google login lives in its file keyring; the keyring settings come from an env file (config "gog_env_file").
  // Only those two values are read, never printed or stored; the file is not changed.
  const env = {};
  const file = process.env.GOG_ENV_FILE || cfg.gog_env_file?.replace(/^~(?=\/)/, os.homedir());
  if (!file) return env;
  for (const line of fs.readFileSync(file, "utf8").split("\n")) {
    const m = line.match(/^(GOG_KEYRING_BACKEND|GOG_KEYRING_PASSWORD)=(.*)$/);
    if (m) env[m[1]] = m[2].replace(/^(['"])(.*)\1$/, "$2");
  }
  return env;
}

function main() {
  const dry = process.argv.includes("--dry-run");
  const cfg = JSON.parse(fs.readFileSync(path.join(HERE, "config.json"), "utf8"));
  const root = process.env.FILING_ROOT || cfg.root_folder_id;
  const only = process.env.FILING_ONLY || null;
  const stateFile = process.env.FILING_STATE || path.join(HERE, "state.json");
  const state = fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, "utf8")) : { filed: {} };
  const save = () => { if (!dry) { fs.writeFileSync(stateFile + ".tmp", JSON.stringify(state, null, 2), { mode: 0o600 }); fs.renameSync(stateFile + ".tmp", stateFile); } };
  const log = (...a) => console.log(new Date().toISOString(), ...a);

  const env = { ...process.env, ...gogEnv(cfg) };
  const gog = (...args) => JSON.parse(execFileSync(GOG, ["-a", cfg.drive_account, "--json", "--no-input", ...args], { env, stdio: ["ignore", "pipe", "pipe"], maxBuffer: 16 << 20 }).toString());
  const mongo = (js) => execFileSync("docker", ["exec", "mongo-container", "mongosh", "OpenSignDB", "--quiet", "--eval", js], { stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 << 20 }).toString().trim();
  const serverFile = (url) => {
    const name = new URL(url).pathname.split("/").pop();
    if (!/^[A-Za-z0-9._-]+$/.test(name)) throw new Error(`unexpected file name ${name}`);
    return execFileSync("docker", ["exec", "OpenSignServer-container", "cat", `/usr/src/app/files/files/${name}`], { maxBuffer: 256 << 20 });
  };

  // completed documents with their signers and creator
  const since = new Date(cfg.since).toISOString();
  const docs = JSON.parse(mongo(`JSON.stringify(db.contracts_Document.find(${only ? `{_id:${JSON.stringify(only)}}` : `{IsCompleted:true, _created_at:{$gte:new Date(${JSON.stringify(since)})}, IsArchive:{$ne:true}}`},
    {Name:1,Signers:1,SignedUrl:1,CertificateUrl:1,IsCompleted:1,_p_CreatedBy:1,_updated_at:1,"AuditTrail.SignedOn":1}).toArray().map(d=>{
      const ids=(d.Signers||[]).map(s=>s.objectId);
      const cs=db.contracts_Contactbook.find({_id:{$in:ids}},{Name:1,Email:1,Company:1}).toArray();
      const owner=db.getCollection("_User").findOne({_id:(d._p_CreatedBy||"").split("$")[1]},{email:1});
      return {id:d._id,name:d.Name,signed:d.SignedUrl,cert:d.CertificateUrl||null,completed:!!d.IsCompleted,owner:owner&&owner.email,
        done:((d.AuditTrail||[]).map(a=>a.SignedOn).filter(Boolean).sort().pop())||d._updated_at,
        signers:ids.map(i=>cs.find(c=>c._id===i)).filter(Boolean).map(c=>({name:c.Name,email:c.Email,company:c.Company||null}))};
    }))`));

  const todo = docs.filter((d) => !state.filed[d.id]);
  if (!todo.length) return;
  let folders = null; // listed once per run, when there is something to file
  const listFolders = () => (folders ??= (gog("drive", "search", `'${root}' in parents and mimeType = 'application/vnd.google-apps.folder' and trashed = false`, "--raw-query", "--max", "500").files || [])
    .map((f) => ({ id: f.id, name: f.name })));

  for (const d of todo) {
    try {
      if (!d.completed) { log(`skip ${d.id}: not completed`); continue; }
      if (!only) {
        if (isTestDocument(d.signers)) { state.filed[d.id] = { skipped: "test document", at: new Date().toISOString() }; save(); continue; }
        const ownerDomain = domainOf(d.owner);
        if (!cfg.owner_domains.includes(ownerDomain)) { state.filed[d.id] = { skipped: `created by someone at ${ownerDomain || "?"}`, at: new Date().toISOString() }; save(); log(`skip ${d.id}: owner domain ${ownerDomain}`); continue; }
      }
      if (!d.cert) { log(`wait ${d.id}: no certificate yet`); continue; }
      const target = counterpartyFolder(d.signers, listFolders(), cfg);
      const names = fileNames(d.name, String(d.done || "").slice(0, 10) || new Date().toISOString().slice(0, 10));
      if (dry) { log(`would file ${d.id} "${d.name}" in ${target.name}${target.existingId ? "" : " (new)"}: ${target.reason}`); continue; }
      let folderId = target.existingId;
      if (!folderId) {
        folderId = (gog("drive", "mkdir", target.name, "--parent", root).folder || {}).id;
        if (!folderId) throw new Error(`could not make folder ${target.name}`);
        folders.push({ id: folderId, name: target.name });
      }
      const present = new Set((gog("drive", "search", `'${folderId}' in parents and trashed = false`, "--raw-query", "--max", "500").files || []).map((f) => f.name));
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tappass-filing-"));
      const uploaded = [];
      try {
        const signedFile = path.join(tmp, "signed.pdf");
        fs.writeFileSync(signedFile, serverFile(d.signed), { mode: 0o600 });
        const oneFile = hasCertificatePages(execFileSync("pdftotext", ["-q", signedFile, "-"], { maxBuffer: 64 << 20 }).toString());
        for (const [kind, url] of oneFile ? [["signed", d.signed]] : [["signed", d.signed], ["certificate", d.cert]]) {
          if (present.has(names[kind])) { uploaded.push({ kind, name: names[kind], note: "already there" }); continue; }
          const f = path.join(tmp, `${kind}.pdf`);
          if (kind !== "signed") fs.writeFileSync(f, serverFile(url), { mode: 0o600 });
          const up = gog("drive", "upload", f, "--parent", folderId, "--name", names[kind], "--mime-type", "application/pdf");
          uploaded.push({ kind, name: names[kind], id: (up.file || up).id });
        }
      } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
      state.filed[d.id] = { at: new Date().toISOString(), folder: target.name, folder_id: folderId, files: uploaded };
      save();
      log(`filed ${d.id} "${d.name}" in ${target.name} (${target.reason})`);
    } catch (e) {
      log(`error ${d.id}: ${(e.stderr?.toString() || e.message || String(e)).split("\n")[0].slice(0, 300)}`);
      process.exitCode = 1;
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
