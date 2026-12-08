// TapPass Sign: unit checks for the Drive filing rules (filing/file-signed.mjs). No Drive, no server.
//
//   node tappass/tests/filing-unit.mjs

import { counterpartyFolder, fileNames, hasCertificatePages, isTestDocument } from "../filing/file-signed.mjs";

const results = [];
const check = (name, ok, detail = "") => { results.push(ok); console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`); return ok; };
const cfg = { internal_domains: ["tappass.ai", "cogniqor.ai"], internal_folder: "TapPass internal" };
const folders = [{ id: "f1", name: "Acme" }, { id: "f2", name: "Northwind Packaging" }, { id: "f3", name: "TapPass internal" }];
const sam = { name: "Sam Jacobs", email: "sam@tappass.ai" };

let r = counterpartyFolder([sam, { name: "Lena Maes", email: "lena.maes@acme.be" }], folders, cfg);
check("acme.be goes to the existing Acme folder", r.existingId === "f1", JSON.stringify(r));
r = counterpartyFolder([sam, { name: "Thomas Reed", email: "thomas.reed@northwindpackaging.com" }], folders, cfg);
check("northwindpackaging.com goes to the existing Northwind Packaging folder", r.existingId === "f2", JSON.stringify(r));
r = counterpartyFolder([sam, { name: "Ruth Oyelaran", email: "ruth@contoso.com" }], folders, cfg);
check("an unknown company gets a new folder named after its domain", r.existingId === null && r.name === "Contoso", JSON.stringify(r));
r = counterpartyFolder([sam, { name: "Ruth Oyelaran", email: "ruth@contoso.com", company: "Contoso Logistics" }], folders, cfg);
check("the contact's company wins over the domain", r.name === "Contoso Logistics" && r.existingId === null, JSON.stringify(r));
r = counterpartyFolder([sam, { name: "Noor Willems", email: "noor.willems@gmail.com" }], folders, cfg);
check("a personal mail address gets a folder with the person's name", r.name === "Noor Willems", JSON.stringify(r));
r = counterpartyFolder([sam, { name: "Someone", email: "x@cogniqor.ai" }], folders, cfg);
check("only TapPass and Cogniqor signers: TapPass internal", r.existingId === "f3", JSON.stringify(r));
r = counterpartyFolder([{ name: "Ann", email: "ann@fabrikam.co.uk" }, sam], folders, cfg);
check("the first outside signer decides, whatever the order; acme.co.uk-style domains work", r.name === "Fabrikam", JSON.stringify(r));
r = counterpartyFolder([sam, { name: "X", email: "x@acm.be" }], folders, cfg);
check("a short domain does not match a longer folder by prefix", r.existingId === null && r.name === "Acm", JSON.stringify(r));

check("test documents: a signer at .invalid", isTestDocument([sam, { email: "a@example.invalid" }]));
check("test documents: a signer at example.com", isTestDocument([{ email: "a@example.com" }]));
check("a real document is not a test document", !isTestDocument([sam, { email: "lena@acme.be" }]));

const n = fileNames('NDA: Acme / TapPass "v2"', "2026-12-08");
check("file names: no characters Drive or Windows dislike, date at the end", n.signed === "NDA Acme TapPass v2 - signed 2026-12-08.pdf" && n.certificate === "NDA Acme TapPass v2 - certificate 2026-12-08.pdf", n.signed);

check("one PDF: a signed PDF that ends with the certificate is recognised",
  hasCertificatePages("Service agreement\f Certificate of Completion\n Summary\n Document Id : abc\n Completed on : 08/12/2026"));
check("one PDF: an older signed PDF without the certificate is not", !hasCertificatePages("Service agreement\n Signed by Thomas Reed"));

console.log(`\n${results.filter(Boolean).length}/${results.length} passed`);
process.exitCode = results.every(Boolean) ? 0 : 1;
