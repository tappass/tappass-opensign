// TapPass Sign: unit checks for automatic field placement (mcp/fields.mjs). No server needed.
//
//   node tappass/tests/fields-unit.mjs [--write <dir>]
//
// --write saves the test PDFs with the planned fields drawn as boxes, to look at.

import fs from "node:fs";
import path from "node:path";
import { PDFDocument, StandardFonts, rgb } from "../mcp/node_modules/pdf-lib/cjs/index.js";
import { planFields, toPlaceholders } from "../mcp/fields.mjs";

const results = [];
const check = (name, ok, detail = "") => { results.push(ok); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`); return ok; };
const writeDir = process.argv.includes("--write") ? process.argv[process.argv.indexOf("--write") + 1] : null;

async function pdf(build) {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  await build(doc, font);
  return Buffer.from(await doc.save());
}
const text = (p, s, x, yTop, size = 10, font) => p.drawText(s, { x, y: p.getHeight() - yTop, size, font });

async function show(name, bytes, plan) {
  if (!writeDir) return;
  const doc = await PDFDocument.load(plan.bytes || bytes);
  const colors = [rgb(0.2, 0.4, 0.9), rgb(0.9, 0.3, 0.3), rgb(0.2, 0.7, 0.3)];
  for (const f of plan.fields) {
    const p = doc.getPage(f.page - 1);
    p.drawRectangle({ x: f.x, y: p.getHeight() - f.y - f.h, width: f.w, height: f.h, borderColor: colors[f.signer % 3], borderWidth: 1, opacity: 0.1, color: colors[f.signer % 3] });
  }
  fs.mkdirSync(writeDir, { recursive: true });
  fs.writeFileSync(path.join(writeDir, `${name}.pdf`), await doc.save());
}

const tappass = { name: "Sam Jacobs", email: "sam@tappass.ai" };
const thomas = { name: "Thomas Reed", email: "thomas.reed@northwind.example" };

// 1. Two columns, the customer on the left; names in the block decide, not the order.
{
  const bytes = await pdf(async (doc, font) => {
    const p = doc.addPage([595, 842]);
    text(p, "SaaS License Agreement", 56, 80, 16, font);
    for (let i = 0; i < 18; i++) text(p, `Clause ${i + 1}. The parties agree to the terms set out in this agreement and its annexes.`, 56, 120 + i * 16, 10, font);
    text(p, "For Northwind Packaging", 56, 470, 10, font); text(p, "For TapPass BV", 320, 470, 10, font);
    text(p, "Name: Thomas Reed", 56, 490, 10, font); text(p, "Name: Sam Jacobs", 320, 490, 10, font);
    text(p, "Signature: ____________________", 56, 540, 10, font); text(p, "Signature: ____________________", 320, 540, 10, font);
    text(p, "Date: ____________", 56, 560, 10, font); text(p, "Date: ____________", 320, 560, 10, font);
  });
  const plan = await planFields(bytes, [tappass, thomas]);
  await show("1-two-columns", bytes, plan);
  const sig = (i) => plan.fields.find((f) => f.signer === i && f.type === "signature");
  check("two columns: both signature labels found", plan.report.signature_labels_found === 2);
  check("two columns: TapPass signs on the right, the customer on the left (by name)", sig(0)?.x > 300 && sig(1)?.x < 300, `${sig(0)?.x}, ${sig(1)?.x}`);
  check("two columns: signature sits on the signature line", sig(0) && Math.abs(sig(0).y + sig(0).h - 542) < 6, JSON.stringify(sig(0)));
  check("two columns: a date field at each Date label, no name field (names are printed)", plan.fields.filter((f) => f.type === "date").length === 2 && !plan.fields.some((f) => f.type === "name"));
  check("two columns: fields stay right of the label and inside the line", plan.fields.every((f) => f.x > 56 && f.x + f.w < 595 - 30));
  check("two columns: no page added", !plan.bytes && !plan.report.page_added);
  const ph = toPlaceholders(plan.fields, [{ id: "AAAAAAAAA1", email: tappass.email }, { id: "AAAAAAAAA2", email: thomas.email }]);
  check("placeholders: one entry per signer, OpenSign shape", ph.length === 2 && ph[0].signerObjId === "AAAAAAAAA1" && ph[0].placeHolder[0].pageNumber === 1
    && ph[0].placeHolder[0].pos.every((w) => typeof w.xPosition === "number" && w.options.status === "required" && w.scale === 1));
  check("placeholders: date fields are the signing date (today, read-only, dd/MM/yyyy)", ph.flatMap((p) => p.placeHolder.flatMap((x) => x.pos)).filter((w) => w.type === "date").every((w) => w.options.validation.format === "dd/MM/yyyy" && w.options.response === "today" && w.options.isReadOnly === true));
}

// 2. Dutch labels, one under the other.
{
  const bytes = await pdf(async (doc, font) => {
    const p = doc.addPage([595, 842]);
    text(p, "Overeenkomst", 56, 80, 16, font);
    text(p, "Naam:", 56, 300, 10, font);
    text(p, "Handtekening:", 56, 350, 10, font);
    text(p, "Datum:", 56, 372, 10, font);
  });
  const plan = await planFields(bytes, [thomas]);
  await show("2-dutch", bytes, plan);
  check("Dutch: Handtekening, Naam and Datum all get a field", ["signature", "name", "date"].every((t) => plan.fields.some((f) => f.type === t)), plan.fields.map((f) => f.type).join(","));
}

// 3. No labels, room on the last page: blocks under the text, two columns.
{
  const bytes = await pdf(async (doc, font) => {
    for (let n = 0; n < 2; n++) { const p = doc.addPage([595, 842]); for (let i = 0; i < (n ? 10 : 40); i++) text(p, `Line ${i + 1} of the letter with an electronic signature mentioned in the text.`, 56, 80 + i * 16, 10, font); }
  });
  const plan = await planFields(bytes, [tappass, thomas, { name: "Anna Smit", email: "anna@example.invalid" }]);
  await show("3-no-labels", bytes, plan);
  check("no labels: body text with 'signature' is not taken as a label", plan.report.signature_labels_found === 0);
  check("no labels: blocks on the last page, under the text", plan.fields.every((f) => f.page === 2 && f.y > 80 + 10 * 16) && !plan.report.page_added);
  check("no labels: each signer gets signature, name and date", [0, 1, 2].every((i) => ["signature", "name", "date"].every((t) => plan.fields.some((f) => f.signer === i && f.type === t))));
  const s = plan.fields.filter((f) => f.type === "signature");
  check("no labels: blocks do not overlap", s.every((a, i) => s.every((b, j) => i === j || a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + 126 <= b.y || b.y + 126 <= a.y)));
}

// 4. No labels, last page full: a signature page is added; the rest of the PDF is unchanged.
{
  const bytes = await pdf(async (doc, font) => {
    const p = doc.addPage([612, 792]);
    for (let i = 0; i < 44; i++) text(p, `Full page line ${i + 1}.`, 56, 60 + i * 16, 10, font);
  });
  const plan = await planFields(bytes, [tappass, thomas], { title: "Full page test" });
  await show("4-full-page", bytes, plan);
  const added = plan.bytes && (await PDFDocument.load(plan.bytes));
  check("full page: a signature page is added at the end", plan.report.page_added && added?.getPageCount() === 2);
  check("full page: the added page has the same size", added && added.getPage(1).getWidth() === 612 && added.getPage(1).getHeight() === 792);
  check("full page: fields are on page 2", plan.fields.every((f) => f.page === 2));
}

// 5. More signers than labels: label first, the rest under the text.
{
  const bytes = await pdf(async (doc, font) => {
    const p = doc.addPage([595, 842]);
    text(p, "Signature of the client: ______________", 56, 300, 10, font);
  });
  const plan = await planFields(bytes, [thomas, tappass]);
  await show("5-mixed", bytes, plan);
  const where = plan.report.placed.map((p) => p.where).join(" | ");
  check("mixed: first signer at the label, second under the text", /at "Signature of the client/.test(plan.report.placed.find((p) => p.signer === thomas.email)?.where || "") && /under the text/.test(plan.report.placed.find((p) => p.signer === tappass.email)?.where || ""), where);
}

let threw = false;
try { await planFields(await pdf(async (d) => { d.addPage(); }), []); } catch { threw = true; }
check("no signers: refused", threw);

console.log(`\n${results.filter(Boolean).length}/${results.length} passed`);
process.exitCode = results.every(Boolean) ? 0 : 1;
