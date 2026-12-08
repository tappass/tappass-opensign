// Signature fields for a PDF: where each signer signs, and where their name and the date go.
//
// 1. Labels: "Signature", "Handtekening", "Signé", "By:" ... in the PDF text get a signature field next to (or under)
//    them; "Name"/"Naam"/"Nom" and "Date"/"Datum" labels close to a signature label get a name and a date field.
//    Each label block goes to the signer whose name, surname or email domain appears around it; the rest in order.
// 2. No (or too few) labels: a block per signer (signature, name, date) under the text on the last page,
//    or on a signature page added at the end when the last page is full.
//
// Positions are PDF points from the top left of the page, as OpenSign stores them (pdf.js viewport at scale 1).

import crypto from "node:crypto";
import { PDFDocument, StandardFonts, rgb } from "pdf-lib";
import { getDocument } from "pdfjs-dist/legacy/build/pdf.mjs";

// OpenSign's own signer colours (src/constant/Utils.js), so the editor looks as if the fields were placed there.
const COLORS = ["#93a3db", "#e6c3db", "#c0e3bc", "#bce3db", "#b8ccdb", "#ceb8db", "#ffccff", "#99ffcc", "#cc99ff", "#ffcc99", "#66ccff", "#ffffcc"];
const DATE_FORMAT = "dd/MM/yyyy";
const BLANK = "[\\s_.…:\\-–—]*";
const LABEL = {
  signature: new RegExp(`^(?:signature|handtekening|signé|signed|getekend|unterschrift|signataire)(?:\\s+(?:of|by|van|du|de|des)\\s+[\\p{L}\\p{N} .'&-]{1,40})?${BLANK}$`, "iu"),
  by: new RegExp(`^(?:by|door|par)\\s*:${BLANK}$`, "iu"),
  name: new RegExp(`^(?:name|naam|nom|full name|printed name|volledige naam|nom et prénom|nom complet)${BLANK}$`, "iu"),
  date: new RegExp(`^(?:date|datum|signed on|getekend op|place and date|plaats en datum|lieu et date|fait le)${BLANK}$`, "iu"),
};
const LABEL_WORD = /^[^_.…:]*?(?=[\s_.…:\-–—]*$)/u; // the label without the blank line after it

const rnd = () => crypto.randomInt(10_000_000, 99_999_999);
const id6 = () => crypto.randomBytes(4).toString("base64url").replace(/[^A-Za-z0-9]/g, "x").slice(0, 6);
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));

async function readText(bytes) {
  const task = getDocument({ data: Uint8Array.from(bytes), isEvalSupported: false, disableFontFace: true, verbosity: 0 });
  const pdf = await task.promise;
  const pages = [];
  try {
    for (let n = 1; n <= pdf.numPages; n++) {
      const page = await pdf.getPage(n);
      const vp = page.getViewport({ scale: 1 });
      const tc = await page.getTextContent();
      const items = [];
      for (const it of tc.items) {
        if (!it.str || !it.str.trim()) continue;
        const [x, y] = vp.convertToViewportPoint(it.transform[4], it.transform[5]);
        const h = Math.max(Math.abs(it.height || 0), Math.hypot(it.transform[2], it.transform[3]), 6);
        items.push({ x0: x, x1: x + Math.abs(it.width || 0), top: y - h, bottom: y, str: it.str });
      }
      pages.push({ n, width: vp.width, height: vp.height, segments: segmentsOf(items) });
    }
  } finally { await task.destroy(); }
  return pages;
}

// Items on one baseline joined into segments; a gap wider than 18 points starts a new segment (two columns).
function segmentsOf(items) {
  items.sort((a, b) => a.bottom - b.bottom || a.x0 - b.x0);
  const lines = [];
  for (const it of items) {
    const line = lines.find((l) => Math.abs(l.bottom - it.bottom) < 2.5);
    if (line) line.items.push(it); else lines.push({ bottom: it.bottom, items: [it] });
  }
  const segs = [];
  for (const l of lines) {
    l.items.sort((a, b) => a.x0 - b.x0);
    let cur = null;
    for (const it of l.items) {
      if (cur && it.x0 - cur.x1 <= 18) {
        cur.text += (it.x0 - cur.x1 > 1.5 && !/\s$/.test(cur.text) ? " " : "") + it.str;
        cur.x1 = Math.max(cur.x1, it.x1); cur.top = Math.min(cur.top, it.top); cur.bottom = Math.max(cur.bottom, it.bottom);
      } else {
        cur = { x0: it.x0, x1: it.x1, top: it.top, bottom: it.bottom, text: it.str };
        segs.push(cur);
      }
    }
  }
  for (const s of segs) s.text = s.text.replace(/\s+/g, " ").trim();
  return segs;
}

function kindOf(text) {
  if (text.length > 70) return null;
  if (LABEL.signature.test(text) || LABEL.by.test(text)) return "signature";
  if (LABEL.name.test(text)) return "name";
  if (LABEL.date.test(text)) return "date";
  return null;
}

// Where the label word ends inside its segment (the blank line after it is where the field goes).
function labelEnd(seg) {
  const word = (seg.text.match(LABEL_WORD)?.[0] || seg.text).trimEnd();
  const colon = seg.text.slice(word.length).match(/^\s*:/)?.[0].length || 0;
  const share = clamp((word.length + colon) / Math.max(seg.text.length, 1), 0, 1);
  return seg.x0 + (seg.x1 - seg.x0) * share;
}

// Free room above (or below) a box between x0 and x1, up to the nearest text.
function room(page, x0, x1, fromY, dir) {
  let edge = dir < 0 ? 0 : page.height;
  for (const s of page.segments) {
    if (s.x1 < x0 || s.x0 > x1) continue;
    if (dir < 0 && s.bottom <= fromY - 1) edge = Math.max(edge, s.bottom);
    if (dir > 0 && s.top >= fromY + 1) edge = Math.min(edge, s.top);
  }
  return Math.abs(fromY - edge);
}

function fieldNextTo(page, seg, type) {
  const x = labelEnd(seg) + 4;
  const lineEnd = /[_.…]{4,}/.test(seg.text) ? seg.x1 : page.width - 36;
  const avail = lineEnd - x;
  if (type === "signature") {
    if (avail >= 90) {
      // bottom just under the line, top a few points clear of the text (or name field) above
      const h = clamp(room(page, x, x + Math.min(avail, 125), seg.bottom, -1) - 6, 24, 50);
      const w = Math.min(avail, h * 2.5);
      return { x, y: seg.bottom + 2 - h, w, h };
    }
    const h = clamp(room(page, seg.x0, seg.x0 + 125, seg.bottom, +1) - 2, 24, 50);
    return { x: seg.x0, y: seg.bottom + 2, w: h * 2.5, h };
  }
  const w = type === "date" ? 100 : 150;
  if (avail >= 60) return { x, y: seg.bottom - 15, w: Math.min(avail, w), h: type === "date" ? 20 : 19 };
  return { x: seg.x0, y: seg.bottom + 2, w, h: type === "date" ? 20 : 19 };
}

function signerTokens(s) {
  const name = (s.name || "").toLowerCase().trim();
  const last = name.split(/\s+/).filter((w) => w.length >= 3).pop();
  const domain = (s.email || "").toLowerCase().split("@")[1]?.split(".").slice(-2, -1)[0];
  const company = (s.company || "").toLowerCase().trim();
  return [[name, 4], [company, 3], [last, 2], [domain && domain.length >= 3 ? domain : null, 1]].filter(([t]) => t);
}

function findLabelBlocks(pages) {
  const blocks = [];
  for (const page of pages) {
    const labels = page.segments.map((s) => ({ s, kind: kindOf(s.text) })).filter((l) => l.kind);
    const sigs = labels.filter((l) => l.kind === "signature").map((l) => ({ page, sig: l.s, name: null, date: null }));
    for (const l of labels.filter((x) => x.kind !== "signature")) {
      let best = null, bestD = Infinity;
      for (const b of sigs) {
        const dx = Math.abs(l.s.x0 - b.sig.x0), dy = Math.abs(l.s.bottom - b.sig.bottom);
        if (dx > 90 || dy > 100 || b[l.kind]) continue;
        if (dx + dy < bestD) { best = b; bestD = dx + dy; }
      }
      if (best) best[l.kind] = l.s;
    }
    for (const b of sigs) {
      const top = Math.min(b.sig.top, b.name?.top ?? Infinity, b.date?.top ?? Infinity) - 140;
      const bottom = Math.max(b.sig.bottom, b.name?.bottom ?? 0, b.date?.bottom ?? 0) + 80;
      b.context = page.segments.filter((s) => s.bottom >= top && s.top <= bottom && s.x1 >= b.sig.x0 - 20 && s.x0 <= b.sig.x0 + 220)
        .map((s) => s.text).join(" ").toLowerCase();
      blocks.push(b);
    }
  }
  // reading order: page, then rows (40 points), then left to right
  return blocks.sort((a, b) => a.page.n - b.page.n || Math.round(a.sig.top / 40) - Math.round(b.sig.top / 40) || a.sig.x0 - b.sig.x0);
}

function matchSigners(signers, blocks) {
  const pairs = [];
  signers.forEach((s, i) => blocks.forEach((b, j) => {
    const score = signerTokens(s).reduce((n, [t, w]) => (b.context.includes(t) ? Math.max(n, w) : n), 0);
    if (score) pairs.push({ i, j, score });
  }));
  pairs.sort((a, b) => b.score - a.score || a.j - b.j);
  const byName = new Map(), used = new Set();
  for (const p of pairs) if (!byName.has(p.i) && !used.has(p.j)) { byName.set(p.i, p.j); used.add(p.j); }
  const free = blocks.map((_, j) => j).filter((j) => !used.has(j));
  return signers.map((_, i) => (byName.has(i) ? { j: byName.get(i), how: "name" } : free.length ? { j: free.shift(), how: "order" } : null));
}

/**
 * Plan fields for a PDF.
 * @param {Uint8Array|Buffer} bytes  the PDF
 * @param {{name:string,email:string,company?:string}[]} signers  in document order
 * @param {{title?:string}} [o]
 * @returns {Promise<{bytes:Buffer|null, fields:{signer:number,page:number,type:string,x:number,y:number,w:number,h:number}[], report:object}>}
 *   bytes is a new PDF only when a signature page was added.
 */
export async function planFields(bytes, signers, o = {}) {
  if (!signers.length) throw new Error("add at least one signer before placing fields");
  const pages = await readText(bytes);
  const blocks = findLabelBlocks(pages);
  const match = matchSigners(signers, blocks);
  const fields = [];
  const placed = [];
  const add = (signer, page, type, box) => fields.push({ signer, page, type, x: box.x, y: box.y, w: box.w, h: box.h });

  match.forEach((m, i) => {
    if (!m) return;
    const b = blocks[m.j];
    add(i, b.page.n, "signature", fieldNextTo(b.page, b.sig, "signature"));
    if (b.name) add(i, b.page.n, "name", fieldNextTo(b.page, b.name, "name"));
    if (b.date) add(i, b.page.n, "date", fieldNextTo(b.page, b.date, "date"));
    placed.push({ signer: signers[i].email, page: b.page.n, where: `at "${b.sig.text.slice(0, 40)}"`, matched_by: m.how });
  });

  // Signers without a label block: a block each under the text of the last page, or on an added page.
  const rest = match.map((m, i) => (m ? null : i)).filter((i) => i !== null);
  let out = null, pageAdded = false;
  if (rest.length) {
    const last = pages[pages.length - 1];
    const BLOCK_H = 126, margin = 56, gutter = 30;
    const colW = (last.width - 2 * margin - gutter) / 2;
    const content = last.segments.filter((s) => s.top < last.height - 60);
    let y0 = (content.length ? Math.max(...content.map((s) => s.bottom)) : 40) + 34;
    const rows = Math.ceil(rest.length / 2);
    let pageNo = last.n, pageW = last.width, pageH = last.height;
    if (y0 + rows * BLOCK_H > last.height - 50) {
      const doc = await PDFDocument.load(bytes, { updateMetadata: false });
      if (doc.isEncrypted) throw new Error("the PDF is protected; place the fields in the app instead");
      const lastPage = doc.getPage(doc.getPageCount() - 1);
      const { width, height } = lastPage.getSize();
      const font = await doc.embedFont(StandardFonts.Helvetica);
      const perPage = Math.max(1, Math.floor((height - 160) / BLOCK_H)) * 2;
      for (let k = 0; k < Math.ceil(rest.length / perPage); k++) {
        const p = doc.addPage([width, height]);
        p.drawText("Signatures", { x: margin, y: height - 72, size: 14, font, color: rgb(0.1, 0.1, 0.1) });
        if (o.title) p.drawText(o.title.slice(0, 90), { x: margin, y: height - 90, size: 9, font, color: rgb(0.45, 0.45, 0.45) });
      }
      out = Buffer.from(await doc.save({ updateFieldAppearances: false }));
      pageAdded = true; pageNo = last.n + 1; pageW = width; pageH = height; y0 = 116;
      const colW2 = (pageW - 2 * margin - gutter) / 2;
      rest.forEach((i, k) => {
        const pg = pageNo + Math.floor(k / perPage), kk = k % perPage;
        const x = margin + (kk % 2) * (colW2 + gutter), y = y0 + Math.floor(kk / 2) * BLOCK_H;
        add(i, pg, "signature", { x, y, w: 150, h: 60 }); add(i, pg, "name", { x, y: y + 64, w: 150, h: 19 }); add(i, pg, "date", { x, y: y + 87, w: 100, h: 20 });
        placed.push({ signer: signers[i].email, page: pg, where: "on the added signature page", matched_by: "order" });
      });
    } else {
      rest.forEach((i, k) => {
        const x = margin + (k % 2) * (colW + gutter), y = y0 + Math.floor(k / 2) * BLOCK_H;
        add(i, pageNo, "signature", { x, y, w: 150, h: 60 }); add(i, pageNo, "name", { x, y: y + 64, w: 150, h: 19 }); add(i, pageNo, "date", { x, y: y + 87, w: 100, h: 20 });
        placed.push({ signer: signers[i].email, page: pageNo, where: "under the text on the last page", matched_by: "order" });
      });
    }
  }
  for (const f of fields) { f.x = Math.round(f.x * 10) / 10; f.y = Math.round(Math.max(0, f.y) * 10) / 10; f.w = Math.round(f.w); f.h = Math.round(f.h); }
  return {
    bytes: out,
    fields,
    report: {
      signature_labels_found: blocks.length,
      page_added: pageAdded,
      placed: placed.sort((a, b) => a.page - b.page),
    },
  };
}

// OpenSign "Placeholders" for a document: one entry per signer (contact), fields grouped per page.
export function toPlaceholders(fields, contacts) {
  let z = 1;
  return contacts.map((c, i) => {
    const counts = {};
    const pages = new Map();
    for (const f of fields.filter((x) => x.signer === i)) {
      counts[f.type] = (counts[f.type] || 0) + 1;
      const base = { name: `${f.type}-${id6()}-${counts[f.type]}`, status: "required" };
      const options = f.type === "date"
        // the signing date: filled in by OpenSign when the person signs ("today"), not editable
        ? { ...base, response: "today", isReadOnly: true, validation: { format: DATE_FORMAT, type: "date-format" } }
        : f.type === "name" ? { ...base, defaultValue: "" } : base;
      if (!pages.has(f.page)) pages.set(f.page, []);
      pages.get(f.page).push({
        xPosition: f.x, yPosition: f.y, isStamp: false, key: rnd(), scale: 1, zIndex: z++,
        type: f.type, options, Width: f.w, Height: f.h,
      });
    }
    return {
      Id: rnd(),
      blockColor: COLORS[i % COLORS.length],
      signerPtr: { __type: "Pointer", className: "contracts_Contactbook", objectId: c.id },
      signerObjId: c.id,
      email: c.email,
      placeHolder: [...pages.entries()].sort((a, b) => a[0] - b[0]).map(([pageNumber, pos]) => ({ pageNumber, pos })),
    };
  });
}
