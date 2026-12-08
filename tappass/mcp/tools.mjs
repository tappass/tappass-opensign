// TapPass Sign MCP tools, shared by the local server (server.mjs, stdio, this machine only) and the
// remote server (remote.mjs, https://sign.tappass.ai/mcp, one OpenSign session per signed-in person).
//
// The tools read documents, templates and contacts and prepare drafts, with the signature fields
// placed (fields.mjs). They cannot send, sign or delete: sending stays one click in the app, after a
// person has checked the fields.

import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { planFields, toPlaceholders } from "./fields.mjs";

const MAX_PDF_BYTES = 50 * 1024 * 1024;
// Remote: the PDF travels inside the tool call as base64, so keep it small.
const MAX_REMOTE_PDF_BYTES = 15 * 1024 * 1024;

// OpenSign's own report ids (cloud/parsefunction/reportsJson.js).
const REPORTS = {
  drafts: "ByHuevtCFY",
  in_progress: "1MwEuxLEkF",
  need_my_signature: "4Hhwbp482K",
  completed: "kQUoW4hUXz",
  declined: "UPr2Fm5WY3",
  expired: "zNqBHXHsYH",
  templates: "6TeaPr321t",
  contacts: "contacts",
};

const iso = (d) => (d && typeof d === "object" ? d.iso : d) || null;
const day = (d) => (iso(d) ? iso(d).slice(0, 10) : null);
const ptr = (className, objectId) => ({ __type: "Pointer", className, objectId });
const out = (obj) => ({ content: [{ type: "text", text: typeof obj === "string" ? obj : JSON.stringify(obj, null, 2) }] });
const fail = (e) => ({ isError: true, content: [{ type: "text", text: `Error: ${e.message || e}` }] });
const titleFromFile = (f) => path.basename(f).replace(/\.pdf$/i, "").replace(/[_-]+/g, " ").trim();
const safeFileName = (n) => path.basename(n).replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^_+/, "") || "document.pdf";

function docStatus(d) {
  if (d.Type === "Folder") return "folder";
  if (d.IsArchive) return "archived";
  if (d.IsDeclined) return "declined";
  if (d.IsCompleted) return "completed";
  if (!d.SignedUrl) return "draft";
  if (d.ExpiryDate && Date.parse(iso(d.ExpiryDate)) < Date.now()) return "expired";
  return "in progress";
}

function signerRows(d) {
  const trail = Array.isArray(d.AuditTrail) ? d.AuditTrail : [];
  return (d.Signers || []).map((s) => {
    const uid = s?.UserId?.objectId;
    const ev = trail.find((a) => a?.UserPtr?.objectId === s.objectId || (uid && a?.UserPtr?.UserId?.objectId === uid) || (s.Email && a?.UserDetails?.Email === s.Email));
    const signed = ev && (ev.Activity === "Signed" || ev.SignedOn);
    return {
      name: s.Name || null,
      email: s.Email || null,
      status: signed ? "signed" : ev?.Activity === "Viewed" || ev?.ViewedOn ? "viewed" : d.IsDeclined ? "declined/none" : "waiting",
      signed_on: signed ? day(ev.SignedOn) : null,
    };
  });
}

/**
 * @param {object} o
 * @param {string} o.api        OpenSign Parse API base, e.g. http://caddy:3003/api/app
 * @param {string} o.appUrl     https://sign.tappass.ai (links for people)
 * @param {string} o.appId      Parse application id
 * @param {() => Promise<string>} o.getToken   the OpenSign session token to act with
 * @param {() => void} [o.onInvalidSession]    called when OpenSign refuses the token (code 209)
 * @param {"local"|"remote"} o.mode            local: files on this machine; remote: PDFs as base64, no downloads
 */
export function createSignServer({ api, appUrl, appId, getToken, onInvalidSession, mode }) {
  const API = api.replace(/\/+$/, "");
  const APP_URL = appUrl.replace(/\/+$/, "");
  const remote = mode === "remote";

  async function headers(extra = {}) {
    const token = await getToken();
    // Some OpenSign functions (getDocument, getReport) read the session from a "sessiontoken" header.
    return { "X-Parse-Application-Id": appId, "X-Parse-Session-Token": token, sessiontoken: token, ...extra };
  }

  async function parseError(r) {
    const text = await r.text();
    try {
      const j = JSON.parse(text);
      if (j.code === 209 && onInvalidSession) onInvalidSession();
      return `${j.error || text} (code ${j.code ?? r.status})`;
    } catch { return `${r.status} ${text.slice(0, 200)}`; }
  }

  // One retry when OpenSign says the session is no longer valid (the remote server then gets a fresh one).
  async function send(url, init, again = true) {
    const r = await fetch(url, { ...init, headers: await headers(init.headers || {}) });
    if (r.ok) return r;
    const msg = await parseError(r);
    if (again && onInvalidSession && /\(code 209\)$/.test(msg)) return send(url, init, false);
    throw new Error(msg);
  }

  async function fn(name, params = {}) {
    const r = await send(`${API}/functions/${name}`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(params),
    }).catch((e) => { throw new Error(`${name}: ${e.message}`); });
    const j = await r.json();
    if (j.result && typeof j.result === "object" && j.result.error) throw new Error(`${name}: ${j.result.error}`);
    return j.result;
  }

  async function rest(method, p, { query, body } = {}) {
    const url = new URL(`${API}${p}`);
    for (const [k, v] of Object.entries(query || {})) url.searchParams.set(k, typeof v === "string" ? v : JSON.stringify(v));
    const r = await send(url, {
      method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined,
    }).catch((e) => { throw new Error(`${method} ${p}: ${e.message}`); });
    return r.json();
  }

  function docLink(d) {
    if (docStatus(d) === "draft") return `${APP_URL}/placeHolderSign/${d.objectId}`;
    return `${APP_URL}/recipientSignPdf/${d.objectId}`;
  }

  function summarize(d) {
    return {
      id: d.objectId,
      name: d.Name,
      status: docStatus(d),
      created: day(d.createdAt),
      sent: day(d.DocSentAt),
      expires: day(d.ExpiryDate),
      signers: signerRows(d),
      link: docLink(d),
    };
  }

  async function report(kind, { search = "", limit = 20, skip = 0 } = {}) {
    const res = await fn("getReport", { reportId: REPORTS[kind], limit, skip, searchTerm: search });
    return Array.isArray(res) ? res : res?.results || [];
  }

  let me = null;
  async function whoami() {
    if (me) return me;
    const user = await rest("GET", "/users/me");
    const ext = await fn("getUserDetails", {});
    me = {
      userId: user.objectId,
      email: user.email,
      name: ext?.Name || user.name,
      role: ext?.UserRole,
      extUserId: ext?.objectId,
      tenantId: ext?.TenantId?.objectId || null,
    };
    return me;
  }

  // language: nl, fr or en. Mails to this signer use it, and the signing page opens in it
  // (hardening/mail-skin.mjs). Left out: an existing contact keeps its language.
  async function ensureContact({ name, email, language }) {
    const clean = email.toLowerCase().replace(/\s/g, "");
    const found = (await report("contacts", { search: clean, limit: 20 })).find((c) => (c.Email || "").toLowerCase() === clean);
    let res;
    if (found) res = { id: found.objectId, name: found.Name, email: found.Email, company: found.Company || null, created: false };
    else {
      const who = await whoami();
      const c = await fn("savecontact", { name, email: clean, tenantId: who.tenantId });
      res = { id: c.objectId, name: c.Name, email: c.Email, created: true };
    }
    if (language) {
      await rest("PUT", `/classes/contracts_Contactbook/${res.id}`, { body: { Language: language } });
      res.language = language;
    }
    return res;
  }

  async function uploadBytes(bytes, fileName) {
    if (bytes.subarray(0, 5).toString("latin1") !== "%PDF-") throw new Error(`${fileName} is not a PDF`);
    const r = await send(`${API}/files/${encodeURIComponent(safeFileName(fileName))}`, {
      method: "POST", headers: { "Content-Type": "application/pdf" }, body: bytes,
    }).catch((e) => { throw new Error(`upload: ${e.message}`); });
    const { url } = await r.json();
    const secure = await fn("fileupload", { url }).catch(() => null);
    return { url: secure?.url || url, size: bytes.length, fileName };
  }

  async function readLocalPdf(filePath) {
    const abs = path.resolve(filePath.replace(/^~(?=$|\/)/, os.homedir()));
    const stat = await fs.stat(abs);
    if (!stat.isFile()) throw new Error(`${abs} is not a file`);
    if (stat.size > MAX_PDF_BYTES) throw new Error(`${abs} is larger than 50 MB`);
    return { bytes: await fs.readFile(abs), fileName: path.basename(abs) };
  }

  function readBase64Pdf(b64, fileName) {
    const clean = b64.replace(/^data:application\/pdf;base64,/, "").replace(/\s+/g, "");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) throw new Error("pdf_base64 is not valid base64");
    const bytes = Buffer.from(clean, "base64");
    if (bytes.length > MAX_REMOTE_PDF_BYTES) throw new Error("the PDF is larger than 15 MB; upload it in the app instead");
    return { bytes, fileName: fileName || "document.pdf" };
  }

  // A file of a document (original, signed, certificate), through the local API when it lives on this server.
  async function fetchFile(src) {
    const u = new URL(src);
    const local = u.pathname.startsWith("/api/app/") ? `${API}${u.pathname.slice("/api/app".length)}${u.search}` : src;
    const r = await fetch(local, { headers: await headers() });
    if (!r.ok) throw new Error(`download: ${r.status}`);
    return Buffer.from(await r.arrayBuffer());
  }

  // Plan the fields; a signature page added by the planner means a new file. Never fails the draft:
  // when placing goes wrong the draft is made without fields and the reason is returned.
  async function withFields(bytes, contacts, title) {
    try {
      const plan = await planFields(bytes, contacts, { title });
      return { bytes: plan.bytes, placeholders: toPlaceholders(plan.fields, contacts), report: plan.report };
    } catch (e) {
      return { bytes: null, placeholders: null, report: { not_placed: e.message || String(e) } };
    }
  }

  function fieldSummary(report) {
    if (report.not_placed) return { placed: false, reason: report.not_placed };
    return { placed: true, page_added: report.page_added, signature_labels_found: report.signature_labels_found, signers: report.placed };
  }

  async function createDraft({ pdf, title, signers, note, send_in_order, days_to_complete, place_fields }) {
    const contacts = [];
    for (const s of signers) contacts.push(await ensureContact(s));
    const name = title || titleFromFile(pdf.fileName);
    const fields = place_fields && contacts.length ? await withFields(pdf.bytes, contacts, name) : null;
    const file = await uploadBytes(fields?.bytes || pdf.bytes, pdf.fileName);
    const doc = await fn("createdocumentfromapp", {
      document: {
        Name: name,
        URL: file.url,
        Note: note || "",
        Signers: contacts.map((c) => ptr("contracts_Contactbook", c.id)),
        ...(fields?.placeholders ? { Placeholders: fields.placeholders } : {}),
        SendinOrder: send_in_order,
        SentToOthers: true,
        TimeToCompleteDays: days_to_complete,
        RemindOnceInEvery: 5,
        AutomaticReminders: false,
        IsTourEnabled: false,
        IsSendMail: true,
      },
    });
    const id = doc.objectId || doc.id;
    const placed = !!fields?.placeholders;
    return {
      id,
      status: "draft (not sent)",
      signers: contacts.map(({ name, email, created, language }) => ({ name, email, new_contact: created, ...(language ? { language } : {}) })),
      fields: fields ? fieldSummary(fields.report) : { placed: false, reason: contacts.length ? "place_fields was off" : "no signers yet" },
      next_step: placed
        ? `Open ${APP_URL}/placeHolderSign/${id}, check where the fields are and press Send.`
        : `Open ${APP_URL}/placeHolderSign/${id} to place the signature fields and press Send.`,
    };
  }

  // ---- server -----------------------------------------------------------------------------

  const server = new McpServer(
    { name: "tappass-sign", version: "0.3.0" },
    {
      instructions:
        "TapPass Sign (self-hosted OpenSign at sign.tappass.ai). Use it to look up signature requests and who still has to sign, " +
        "templates and contacts, and to prepare drafts from a PDF or a template. Drafts from a PDF get their signature fields " +
        "placed automatically (at the signature labels in the PDF, else under the text or on an added signature page). " +
        "Drafts are never sent from here: give the person the returned link, and tell them where the fields went, " +
        "so they check them and press Send themselves.",
    },
  );

  server.registerTool("whoami", {
    title: "Who am I in TapPass Sign",
    description: "The OpenSign account this server acts as (name, email, role).",
    inputSchema: {},
    annotations: { readOnlyHint: true },
  }, async () => { try { const w = await whoami(); return out({ name: w.name, email: w.email, role: w.role }); } catch (e) { return fail(e); } });

  server.registerTool("list_documents", {
    title: "List documents",
    description: "List signature documents by status: drafts, in_progress (sent, waiting for signers), need_my_signature, completed, declined or expired. Optional search on the title.",
    inputSchema: {
      status: z.enum(["drafts", "in_progress", "need_my_signature", "completed", "declined", "expired"]).default("in_progress"),
      search: z.string().max(100).optional(),
      limit: z.number().int().min(1).max(100).default(20),
    },
    annotations: { readOnlyHint: true },
  }, async ({ status, search, limit }) => {
    try {
      const rows = await report(status, { search, limit });
      return out({ status, count: rows.length, documents: rows.map(summarize) });
    } catch (e) { return fail(e); }
  });

  server.registerTool("get_document", {
    title: "Get one document",
    description: "Details of one document: status, each signer's status, dates, note, and links to the original, signed PDF and completion certificate.",
    inputSchema: { id: z.string().regex(/^[A-Za-z0-9]{10}$/, "an OpenSign object id (10 letters/digits)") },
    annotations: { readOnlyHint: true },
  }, async ({ id }) => {
    try {
      const d = await fn("getDocument", { docId: id });
      const doc = d?.toJSON ? d.toJSON() : d;
      return out({
        ...summarize(doc),
        note: doc.Note || null,
        description: doc.Description || null,
        completed: doc.IsCompleted ? true : false,
        decline_reason: doc.DeclineReason || null,
        send_in_order: !!doc.SendinOrder,
        fields_placed: Array.isArray(doc.Placeholders) && doc.Placeholders.length > 0,
        files: { original: doc.URL || null, signed: doc.IsCompleted ? doc.SignedUrl || null : null, certificate: doc.CertificateUrl || null },
        ...(remote ? { download: `Open ${docLink(doc)} to download the PDF and the certificate.` } : {}),
      });
    } catch (e) { return fail(e); }
  });

  server.registerTool("list_templates", {
    title: "List templates",
    description: "Templates you can create documents from, with the signer roles each template expects.",
    inputSchema: { search: z.string().max(100).optional(), limit: z.number().int().min(1).max(100).default(20) },
    annotations: { readOnlyHint: true },
  }, async ({ search, limit }) => {
    try {
      const rows = await report("templates", { search, limit });
      return out(rows.map((t) => ({
        id: t.objectId,
        name: t.Name,
        roles: [...new Set((t.Placeholders || []).map((p) => p.Role).filter((r) => r && r !== "prefill"))],
        created: day(t.createdAt),
      })));
    } catch (e) { return fail(e); }
  });

  server.registerTool("find_contacts", {
    title: "Find contacts",
    description: "Search your TapPass Sign contact book by name or email.",
    inputSchema: { search: z.string().max(100).optional(), limit: z.number().int().min(1).max(100).default(20) },
    annotations: { readOnlyHint: true },
  }, async ({ search, limit }) => {
    try {
      const rows = await report("contacts", { search, limit });
      return out(rows.map((c) => ({ id: c.objectId, name: c.Name, email: c.Email, company: c.Company || null, job_title: c.JobTitle || null })));
    } catch (e) { return fail(e); }
  });

  const LANGUAGE = z.enum(["nl", "fr", "en"]).optional()
    .describe("Language of the mails to this person and of the signing page: nl, fr or en. Left out: unchanged (new contacts: by domain, else English)");

  server.registerTool("add_contact", {
    title: "Add a contact",
    description: "Add a person to your contact book (or return the existing contact with that email). Optionally set the language of their mails (nl, fr, en).",
    inputSchema: { name: z.string().min(1).max(120), email: z.string().email(), language: LANGUAGE },
  }, async ({ name, email, language }) => {
    try { return out(await ensureContact({ name, email, language })); } catch (e) { return fail(e); }
  });

  const signerInput = z.object({ name: z.string().min(1).max(120), email: z.string().email(), language: LANGUAGE });
  const draftOptions = {
    title: z.string().max(250).optional(),
    signers: z.array(signerInput).max(20).default([]),
    note: z.string().max(500).optional().describe("Note shown to signers"),
    send_in_order: z.boolean().default(false),
    days_to_complete: z.number().int().min(1).max(365).default(15),
    place_fields: z.boolean().default(true).describe(
      "Place each signer's signature (and name and date) fields: at the signature labels in the PDF, matched to signers by the " +
      "names around them, else in the order of the signers list; without labels, under the text on the last page or on an added " +
      "signature page. List signers in the order they sign in the document."),
  };

  if (remote) {
    server.registerTool("create_draft_from_pdf", {
      title: "Prepare a draft from a PDF",
      description:
        "Create a draft signature request from a PDF (sent as base64, at most 15 MB) with the given signers. Nothing is sent. " +
        "The signature fields are placed for each signer (see place_fields). Returns a link where the person checks the fields " +
        "and presses Send. For a PDF you cannot read as bytes, " +
        "ask the person to upload it in the app at https://sign.tappass.ai instead.",
      inputSchema: {
        pdf_base64: z.string().min(8).max(21_000_000).describe("The PDF file, base64 encoded"),
        file_name: z.string().min(1).max(200).describe("File name, e.g. NDA Acme.pdf"),
        ...draftOptions,
      },
    }, async ({ pdf_base64, file_name, ...rest }) => {
      try { return out(await createDraft({ pdf: readBase64Pdf(pdf_base64, file_name), ...rest })); } catch (e) { return fail(e); }
    });
  } else {
    server.registerTool("create_draft_from_pdf", {
      title: "Prepare a draft from a PDF",
      description:
        "Upload a PDF from this machine and create a draft signature request with the given signers. Nothing is sent. " +
        "The signature fields are placed for each signer (see place_fields). Returns a link where the person checks the fields and presses Send.",
      inputSchema: { file_path: z.string().min(1).describe("Path to a PDF on this machine"), ...draftOptions },
    }, async ({ file_path, ...rest }) => {
      try { return out(await createDraft({ pdf: await readLocalPdf(file_path), ...rest })); } catch (e) { return fail(e); }
    });
  }

  server.registerTool("place_signature_fields", {
    title: "Place signature fields in a draft",
    description:
      "Place the signature (and name and date) fields of a draft that has none yet, for its signers: at the signature labels in " +
      "the PDF, else under the text on the last page or on an added signature page. With replace=true, fields placed earlier are " +
      "replaced. Only drafts; nothing is sent. Returns where each signer's fields went and the link to check them.",
    inputSchema: {
      id: z.string().regex(/^[A-Za-z0-9]{10}$/, "an OpenSign object id (10 letters/digits)"),
      replace: z.boolean().default(false),
    },
  }, async ({ id, replace }) => {
    try {
      const d = await fn("getDocument", { docId: id });
      const doc = d?.toJSON ? d.toJSON() : d;
      if (!doc?.objectId) throw new Error("document not found or no access");
      if (docStatus(doc) !== "draft") throw new Error(`this document is ${docStatus(doc)}, not a draft; fields can only be placed in drafts`);
      const widgets = (doc.Placeholders || []).reduce((n, p) => n + (p.placeHolder || []).reduce((m, pg) => m + (pg.pos || []).length, 0), 0);
      if (widgets && !replace) throw new Error(`this draft already has ${widgets} field(s); call again with replace=true to replace them`);
      const signers = (doc.Signers || []).filter((s) => s?.objectId);
      if (!signers.length) throw new Error("this draft has no signers yet; add them in the app first");
      const contacts = signers.map((s) => ({ id: s.objectId, name: s.Name || "", email: s.Email || "", company: s.Company || null }));
      const fields = await withFields(await fetchFile(doc.URL), contacts, doc.Name);
      if (!fields.placeholders) throw new Error(`could not place the fields: ${fields.report.not_placed}`);
      const body = { Placeholders: fields.placeholders };
      if (fields.bytes) body.URL = (await uploadBytes(fields.bytes, `${doc.Name || "document"}.pdf`)).url;
      await rest("PUT", `/classes/contracts_Document/${id}`, { body });
      return out({ id, status: "draft (not sent)", fields: fieldSummary(fields.report), next_step: `Open ${APP_URL}/placeHolderSign/${id}, check where the fields are and press Send.` });
    } catch (e) { return fail(e); }
  });

  server.registerTool("signing_status", {
    title: "Who still has to sign",
    description:
      "Open signature requests (sent, not completed): per document who signed, who opened it and who has not, how many days it " +
      "has been waiting and when it expires. Oldest first. Also lists the documents waiting for your own signature. " +
      "Reminders are sent from the app, not from here.",
    inputSchema: { search: z.string().max(100).optional(), limit: z.number().int().min(1).max(100).default(50) },
    annotations: { readOnlyHint: true },
  }, async ({ search, limit }) => {
    try {
      const daysSince = (d) => (iso(d) ? Math.floor((Date.now() - Date.parse(iso(d))) / 86_400_000) : null);
      const rows = (await report("in_progress", { search, limit })).filter((d) => docStatus(d) === "in progress");
      const docs = rows.map((d) => {
        const signers = signerRows(d);
        const sent = d.DocSentAt || d.createdAt;
        const expires = iso(d.ExpiryDate) ? Math.ceil((Date.parse(iso(d.ExpiryDate)) - Date.now()) / 86_400_000) : null;
        return {
          id: d.objectId,
          name: d.Name,
          sent: day(sent),
          days_waiting: daysSince(sent),
          expires: day(d.ExpiryDate),
          expires_in_days: expires,
          ...(expires !== null && expires <= 3 ? { attention: expires < 0 ? "expired" : "expires within 3 days" } : {}),
          signed: signers.filter((s) => s.status === "signed").map((s) => ({ name: s.name, email: s.email, on: s.signed_on })),
          waiting_for: signers.filter((s) => s.status !== "signed").map((s) => ({ name: s.name, email: s.email, opened: s.status === "viewed" })),
          in_order: !!d.SendinOrder,
          link: `${APP_URL}/recipientSignPdf/${d.objectId}`,
        };
      }).sort((a, b) => (b.days_waiting ?? 0) - (a.days_waiting ?? 0));
      const mine = (await report("need_my_signature", { search, limit: 50 })).map((d) => ({
        id: d.objectId, name: d.Name, sent: day(d.DocSentAt || d.createdAt), link: `${APP_URL}/recipientSignPdf/${d.objectId}`,
      }));
      return out({ open: docs.length, documents: docs, waiting_for_your_signature: mine });
    } catch (e) { return fail(e); }
  });

  server.registerTool("create_draft_from_template", {
    title: "Prepare a draft from a template",
    description:
      "Create a draft from a template, filling each signer role with a person. The template's signature fields are kept, " +
      "so the draft is ready to send. Nothing is sent: returns a link where the person checks it and presses Send.",
    inputSchema: {
      template_id: z.string().regex(/^[A-Za-z0-9]{10}$/),
      signers: z.array(signerInput.extend({ role: z.string().min(1).max(100) })).min(1).max(20)
        .describe("One entry per template role, e.g. {role:'Client', name, email}"),
      title: z.string().max(250).optional(),
      note: z.string().max(500).optional(),
    },
  }, async ({ template_id, signers, title, note }) => {
    try {
      const t = await fn("getTemplate", { templateId: template_id });
      const tpl = t?.toJSON ? t.toJSON() : t;
      if (!tpl?.objectId) throw new Error("template not found or no access");
      const placeholders = Array.isArray(tpl.Placeholders) ? structuredClone(tpl.Placeholders) : [];
      const roles = [...new Set(placeholders.map((p) => p.Role).filter((r) => r && r !== "prefill"))];
      const byRole = new Map(signers.map((s) => [s.role.trim().toLowerCase(), s]));
      const missing = roles.filter((r) => !byRole.has(r.toLowerCase()));
      const unknown = signers.filter((s) => !roles.some((r) => r.toLowerCase() === s.role.trim().toLowerCase())).map((s) => s.role);
      if (missing.length || unknown.length) {
        throw new Error(`template roles are [${roles.join(", ")}]` + (missing.length ? `; missing: ${missing.join(", ")}` : "") + (unknown.length ? `; unknown: ${unknown.join(", ")}` : ""));
      }
      const contactByRole = new Map();
      for (const r of roles) contactByRole.set(r, await ensureContact(byRole.get(r.toLowerCase())));
      for (const p of placeholders) {
        const c = contactByRole.get(p.Role);
        if (!c) continue;
        p.signerPtr = ptr("contracts_Contactbook", c.id);
        p.signerObjId = c.id;
        p.email = c.email;
      }
      const doc = await fn("createdocumentfromapp", {
        document: {
          Name: title || tpl.Name,
          URL: tpl.URL,
          Note: note ?? tpl.Note ?? "",
          Description: tpl.Description || "",
          Placeholders: placeholders,
          Signers: roles.map((r) => ptr("contracts_Contactbook", contactByRole.get(r).id)),
          SendinOrder: !!tpl.SendinOrder,
          SendInOrderStrict: !!tpl.SendInOrderStrict,
          SentToOthers: true,
          AutomaticReminders: !!tpl.AutomaticReminders,
          RemindOnceInEvery: Number(tpl.RemindOnceInEvery || 5),
          TimeToCompleteDays: Number(tpl.TimeToCompleteDays || 15),
          IsEnableOTP: !!tpl.IsEnableOTP,
          AllowModifications: !!tpl.AllowModifications,
          IsTourEnabled: false,
          IsSendMail: true,
          TemplateId: ptr("contracts_Template", tpl.objectId),
          ...(tpl.SignatureType ? { SignatureType: tpl.SignatureType } : {}),
          ...(tpl.NotifyOnSignatures !== undefined ? { NotifyOnSignatures: tpl.NotifyOnSignatures } : {}),
        },
      });
      const id = doc.objectId || doc.id;
      return out({
        id,
        status: "draft (not sent)",
        roles: roles.map((r) => ({ role: r, name: contactByRole.get(r).name, email: contactByRole.get(r).email })),
        next_step: `Open ${APP_URL}/placeHolderSign/${id} to check the fields and press Send.`,
      });
    } catch (e) { return fail(e); }
  });

  if (!remote) {
    server.registerTool("download_document", {
      title: "Download a document",
      description: "Save the signed PDF (default), the original PDF or the completion certificate of a document to a folder on this machine.",
      inputSchema: {
        id: z.string().regex(/^[A-Za-z0-9]{10}$/),
        which: z.enum(["signed", "original", "certificate"]).default("signed"),
        directory: z.string().default("~/Downloads"),
      },
    }, async ({ id, which, directory }) => {
      try {
        const d = await fn("getDocument", { docId: id });
        const doc = d?.toJSON ? d.toJSON() : d;
        const src = which === "original" ? doc.URL : which === "certificate" ? doc.CertificateUrl : doc.IsCompleted ? doc.SignedUrl : null;
        if (!src) throw new Error(which === "signed" ? "this document is not completed yet; there is no signed PDF" : `no ${which} file for this document`);
        const bytes = await fetchFile(src);
        const dir = path.resolve(directory.replace(/^~(?=$|\/)/, os.homedir()));
        await fs.mkdir(dir, { recursive: true });
        const safe = (doc.Name || id).replace(/[^A-Za-z0-9 ._-]+/g, "_").trim().slice(0, 120) || id;
        const file = path.join(dir, `${safe}${which === "signed" ? " (signed)" : which === "certificate" ? " (certificate)" : ""}.pdf`);
        await fs.writeFile(file, bytes, { mode: 0o600 });
        return out({ saved: file });
      } catch (e) { return fail(e); }
    });
  }

  return server;
}
