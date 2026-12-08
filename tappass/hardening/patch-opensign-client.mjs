// TapPass patches for the pinned OpenSign web app image (the built files in build/assets).
// Runs inside the client container at every start, before `npm start` (see docker-compose.override.yml).
//
// Why: the server patch otp-6-digits makes emailed codes 6 digits, but the web app only accepts
// 4 digits in its code boxes (pattern [0-9]{4}, maxLength 4). Without this patch a signer cannot
// type the code from the mail (found in the real mail test, 2026-12-07).
//
// Each patch replaces an exact piece of built code. It must be found exactly `count` times in
// build/assets/*.js (or already be applied). Otherwise this script exits non-zero and the web app
// does NOT start: fail closed, as with hardening/patch-opensign.mjs. After an image update, look
// up the new built text and adapt the patch.

import fs from 'node:fs';
import path from 'node:path';

const DIR = process.env.ASSETS_DIR || '/usr/src/app/build/assets';

const PATCHES = [
  {
    id: 'code-box-6-digits',
    why: 'signer login, email check and profile code boxes accept the 6-digit code',
    find: 'type:`tel`,pattern:`[0-9]{4}`,className:`w-full op-input',
    replace: 'type:`tel`,pattern:`[0-9]{6}`,className:`w-full op-input',
    count: 3,
  },
  {
    id: 'verify-modal-6-digits',
    why: 'email verification box on the signing page accepts the 6-digit code',
    find: 'autoComplete:`one-time-code`,pattern:`[0-9]{4}`,maxLength:4,',
    replace: 'autoComplete:`one-time-code`,pattern:`[0-9]{6}`,maxLength:6,',
    count: 1,
  },
  {
    id: 'login-code-6-digits',
    why: 'verification code box on the login page accepts the 6-digit code',
    // the minified name of the jsx helper changes between builds (C in 3.3.0, T in 3.3.1)
    findRe: /(children:[A-Za-z_$]+\(`verification-code`\)\}\),\(0,[A-Za-z_$]+\.jsx\)\(`input`,\{type:`text`,inputMode:`numeric`,)maxLength:4,/g,
    doneRe: /children:[A-Za-z_$]+\(`verification-code`\)\}\),\(0,[A-Za-z_$]+\.jsx\)\(`input`,\{type:`text`,inputMode:`numeric`,maxLength:6,/g,
    find: null,
    replace: '$1maxLength:6,',
    groups: true,
    count: 1,
  },
  // Product name: every place the built app writes the name as a literal. These patches replace
  // all occurrences (the count changes between versions); they need at least one, so a renamed
  // constant fails closed instead of letting the old name back in unnoticed.
  { id: 'name-literal', all: true, why: 'product name shown in titles, menus and messages', find: '`OpenSign™`', replace: '`TapPass Sign`' },
  { id: 'name-local-qa', all: true, why: 'product name of local builds', find: '`OpenSign™ Local QA`', replace: '`TapPass Sign`' },
  { id: 'name-mail-footer', all: true, why: 'footer of mails the app builds itself', find: 'Team OpenSign™', replace: 'Team TapPass Sign' },
  { id: 'name-mail-builder', all: true, why: 'default text of the mail template editor', find: 'This is an automated email from OpenSign™.', replace: 'This is an automated email from TapPass Sign.' },
  { id: 'name-pdf-stamp', all: true, why: 'document id line that is printed on the pages of a signed PDF', find: '`OpenSign™ DocumentId: ${n} `', replace: '`TapPass Sign DocumentId: ${n} `' },
  { id: 'name-social-labels', all: true, why: 'screen-reader labels of the footer links', find: '`OpenSign\'s `', replace: '`TapPass Sign\'s `' },
  // Built-in logo and favicon (used on the signer pages before any login): the TapPass files in /brand.
  { id: 'default-logo', all: true, why: 'built-in logo on the signer pages', findRe: /`\/assets\/logo-[A-Za-z0-9_-]+\.png`/g, find: null, replace: '`/brand/tappass-full-light.svg`' },
  { id: 'default-favicon', all: true, why: 'built-in favicon', findRe: /fev_Icon:`data:image\/png;base64,[A-Za-z0-9+\/=]+`/g, find: null, replace: 'fev_Icon:`/brand/tappass-favicon.svg`' },
  // Dutch: the app ships no Dutch. hardening/locales/nl/translation.json is copied in below; these add
  // it to the language list and the allowed languages.
  { id: 'nl-in-language-menu', why: 'Nederlands in the language menu', find: '{value:`en`,text:`English`},{value:`es`,', replace: '{value:`en`,text:`English`},{value:`nl`,text:`Nederlands`},{value:`es`,', count: 1 },
  { id: 'nl-allowed', why: 'Dutch is an allowed language', find: 'whitelist:[`en`,`es`,`fr`,`it`,`de`,`hi`,`kr`]', replace: 'whitelist:[`en`,`nl`,`es`,`fr`,`it`,`de`,`hi`,`kr`]', count: 1 },
  // Signing links in TapPass mails end in ?lng=nl|fr|en (hardening/mail-skin.mjs): the app opens in the
  // language of the mail. Without it, the browser language decides, as before.
  { id: 'lang-from-link', why: 'language from the ?lng= of the signing link', find: 'detection:{order:[`localStorage`,`navigator`]', replace: 'detection:{order:[`querystring`,`localStorage`,`navigator`]', count: 1 },
  // No third-party calls from a signer's browser: the PDF engine worker, the animation player and the
  // bootstrap stylesheet were loaded from unpkg.com (over http) and cdn.jsdelivr.net. They are served
  // from sign.tappass.ai: the first two are copied from the image's own node_modules (same versions as
  // the bundle, see VENDOR below), bootstrap from brand/vendor (same SRI hash as the original link).
  { id: 'pdf-worker-local', all: true, why: 'PDF engine worker from this site, not unpkg.com', findRe: /`\/\/unpkg\.com\/pdfjs-dist@\$\{[A-Za-z_$]+\}\/legacy\/build\/pdf\.worker\.min\.mjs`/g, find: null, replace: '`/vendor/pdf.worker.min.mjs`' },
  { id: 'lottie-wasm-local', all: true, why: 'animation player from this site, not jsdelivr or unpkg', findRe: /`https:\/\/(?:cdn\.jsdelivr\.net\/npm|unpkg\.com)\/@lottiefiles\/dotlottie-web@[0-9.]+\/dist\/dotlottie-player\.wasm`/g, find: null, replace: '`/vendor/dotlottie-player.wasm`' },
  { id: 'bootstrap-css-local', why: 'bootstrap stylesheet from this site, not jsdelivr', find: 'href="https://cdn.jsdelivr.net/npm/bootstrap@4.0.0/dist/css/bootstrap.min.css"', replace: 'href="/brand/vendor/bootstrap-4.0.0.min.css"', count: 1 },
  // One PDF (server patch one-pdf-with-certificate): the signed PDF ends with the completion certificate, so the
  // download dialog offers only "Download PDF"; its "PDF + certificate" zip would only add a copy. Documents
  // completed before that patch went live (2026-12-08 about 13:38 UTC; the last completion before it was 12:36 UTC)
  // have no certificate pages: for them the dialog keeps the zip option. Old means: created and last signed
  // (audit trail SignedOn) before the cutoff. The creation time counts because the signer's success page holds
  // the document as loaded before signing; the success page after signing (/success) knows no dates at all and
  // only follows a completion now, so no dates counts as new. A document created before the cutoff and completed
  // after it keeps the zip (a copy, nothing missing).
  {
    id: 'download-only-pdf',
    why: 'the download dialog offers the one PDF; documents completed before it keep the PDF + certificate zip',
    findRe: /(\{id:1,label:([A-Za-z_$]+)\(`download-pdf`\)\}),\{id:2,label:\2\(`pdf-certificate`\)\}\](,[A-Za-z_$]+=async\(\)=>\{if\([A-Za-z_$]+===1\)await [A-Za-z_$]+\(([A-Za-z_$]+)\.pdfDetails)/g,
    doneRe: /\/\*tappass-one-pdf\*\//g,
    find: null,
    replace: '$1].concat(+new Date([$4?.pdfDetails?.[0]?.createdAt,...($4?.pdfDetails?.[0]?.AuditTrail||[]).map(tp=>tp?.SignedOn)].map(tp=>tp?.iso||tp).filter(Boolean).sort().pop()||Date.now())<Date.parse(`2026-12-08T13:00:00Z`)?[{id:2,label:$2(`pdf-certificate`)}]:[])/*tappass-one-pdf*/$3',
    groups: true,
    count: 1,
  },
  // Added at the end of the page body, after the app root:
  // 1. Icons: the built app uses Font Awesome classes (mostly the Pro style fa-light) but loads no icon font,
  //    so icons were blank. brand/vendor/fontawesome-tappass.css explains how the free font stands in.
  // 2. AGPL-3.0 section 13: every user of the service, signers included, gets a link to the source of the
  //    version that runs. Small and quiet, bottom left: above the staff sidebar (z 500), under dialogs (z 999).
  //    brand/tappass-source.js sets the text in the app language (Broncode, Code source, Source code).
  // 3. The style hides OpenSign's own social links in the staff sidebar footer (OpenSign Labs' GitHub,
  //    LinkedIn, X, Discord): not ours. It is here, not in brand/tappass-app.css, because browsers keep that
  //    file cached; the ?v= on the links below does the same job for those files.
  // The find includes the </body> line, which the replacement moves down: so the find is not in the
  // replacement, and a restart sees the patch as already applied.
  {
    id: 'body-additions',
    why: 'icon font from this site, link to the source code (AGPL) on every page',
    find: '<div id="root" style="touch-action: pan-x pan-y"></div>\n  </body>',
    replace: '<div id="root" style="touch-action: pan-x pan-y"></div>\n'
      + '    <link rel="stylesheet" href="/brand/vendor/fontawesome-free-6.7.2/css/all.min.css">\n'
      + '    <link rel="stylesheet" href="/brand/vendor/fontawesome-tappass.css?v=1">\n'
      + '    <a id="tp-source" href="https://github.com/tappass/tappass-opensign" target="_blank" rel="noopener" style="position:fixed;left:8px;bottom:4px;z-index:600;font-size:11px;line-height:1.4;color:#8a8f98;text-decoration:none">Source code</a>\n'
      + '    <style>aside.os-sidebar > footer{display:none!important}#tp-source:hover,#tp-source:focus-visible{text-decoration:underline}</style>\n'
      + '    <script src="/brand/tappass-source.js?v=2"></script>\n  </body>',
    count: 1,
  },
];

const files = [...fs.readdirSync(DIR).filter((f) => f.endsWith('.js')).map((f) => path.join(DIR, f)), path.join(DIR, '..', 'index.html')];
const src = new Map(files.map((f) => [f, fs.readFileSync(f, 'utf8')]));
const occurrences = (text, needle) => (needle instanceof RegExp ? (text.match(needle) || []).length : text.split(needle).length - 1);

let failed = false;
const changed = new Set();
for (const p of PATCHES) {
  let found = 0;
  let done = 0;
  for (const [f, text] of src) {
    found += occurrences(text, p.findRe || p.find);
    done += occurrences(text, p.doneRe || p.replace);
  }
  if (p.all ? (found === 0 && done > 0) : (found === 0 && done === p.count)) {
    console.log(`tappass-client-patch: ${p.id}: already applied`);
    continue;
  }
  if (p.all ? found === 0 : (found !== p.count || done !== 0)) {
    console.error(`tappass-client-patch: FATAL ${p.id}: expected ${p.all ? 'at least 1' : p.count} x original, found ${found} (and ${done} x patched). Adapt the patch to this image.`);
    failed = true;
    continue;
  }
  for (const [f, text] of src) {
    if (occurrences(text, p.findRe || p.find) > 0) {
      src.set(f, p.findRe ? text.replace(p.findRe, p.groups ? p.replace : () => p.replace) : text.split(p.find).join(p.replace));
      changed.add(f);
    }
  }
  console.log(`tappass-client-patch: ${p.id}: applied (${p.why})`);
}

// Translations: the product name inside the text values (keys stay as they are, they are looked up by name).
const LOCALES = process.env.LOCALES_DIR || path.join(DIR, '..', 'locales');
const rename = (v) => v.replace(/OpenSign™/gi, 'TapPass Sign').replace(/OpenSign(?![\w-])/gi, 'TapPass Sign');
const walk = (o) => {
  for (const k of Object.keys(o)) {
    if (typeof o[k] === 'string') o[k] = rename(o[k]);
    else if (o[k] && typeof o[k] === 'object') walk(o[k]);
  }
};
const localeOut = new Map();
for (const lang of fs.existsSync(LOCALES) ? fs.readdirSync(LOCALES) : []) {
  const f = path.join(LOCALES, lang, 'translation.json');
  if (!fs.existsSync(f)) continue;
  const before = fs.readFileSync(f, 'utf8');
  const j = JSON.parse(before);
  walk(j);
  const after = JSON.stringify(j, null, 2);
  if (after !== JSON.stringify(JSON.parse(before), null, 2)) localeOut.set(f, after);
}
// Dutch, kept in this repository (translated 2026-12-07; formal "u").
const NL_SRC = process.env.NL_LOCALE || '/hardening/locales/nl/translation.json';
const NL_DST = path.join(LOCALES, 'nl', 'translation.json');
if (fs.existsSync(NL_SRC)) {
  const nlText = JSON.stringify(JSON.parse(fs.readFileSync(NL_SRC, 'utf8')), null, 2);
  if (!fs.existsSync(NL_DST) || fs.readFileSync(NL_DST, 'utf8') !== nlText) localeOut.set(NL_DST, nlText);
} else {
  console.error(`tappass-client-patch: FATAL locale-nl: ${NL_SRC} is missing`);
  failed = true;
}
if (localeOut.size) console.log(`tappass-client-patch: locale-names: renamed in ${localeOut.size} languages`);
else console.log('tappass-client-patch: locale-names: already applied');

// Vendor files served from /vendor (see the *-local patches above).
const MODULES = process.env.MODULES_DIR || path.join(DIR, '..', '..', 'node_modules');
const VENDOR = [
  ['pdfjs-dist/legacy/build/pdf.worker.min.mjs', 'pdf.worker.min.mjs'],
  ['@lottiefiles/dotlottie-web/dist/dotlottie-player.wasm', 'dotlottie-player.wasm'],
];
const vendorOut = [];
for (const [from, to] of VENDOR) {
  const src = path.join(MODULES, from), dst = path.join(DIR, '..', 'vendor', to);
  if (!fs.existsSync(src)) { console.error(`tappass-client-patch: FATAL vendor: ${from} is not in the image`); failed = true; continue; }
  if (!fs.existsSync(dst) || !fs.readFileSync(dst).equals(fs.readFileSync(src))) vendorOut.push([src, dst]);
}
console.log(`tappass-client-patch: vendor: ${vendorOut.length ? `copied ${vendorOut.length} files` : 'already in place'}`);

if (failed) process.exit(1);
for (const [src, dst] of vendorOut) { fs.mkdirSync(path.dirname(dst), { recursive: true }); fs.copyFileSync(src, dst); }
for (const f of changed) fs.writeFileSync(f, src.get(f));
for (const [f, text] of localeOut) { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, text); }
console.log('tappass-client-patch: all patches in place');
