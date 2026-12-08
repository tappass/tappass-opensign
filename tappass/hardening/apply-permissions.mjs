// Tighten Parse class-level permissions (CLPs) that upstream OpenSign leaves open to anonymous
// internet users (TapPass security audit, 2026-12-07). Idempotent: run again after every image update.
//
//   docker exec OpenSignServer-container node /hardening/apply-permissions.mjs        (apply)
//   docker exec OpenSignServer-container node /hardening/apply-permissions.mjs --dry  (show only)
//
// Runs inside the server container: it uses MASTER_KEY from the container env and localhost,
// the only place the master key is accepted.

const BASE = 'http://localhost:8080/app';
const H = {
  'X-Parse-Application-Id': process.env.APP_ID || 'opensign',
  'X-Parse-Master-Key': process.env.MASTER_KEY,
  'Content-Type': 'application/json',
};
const DRY = process.argv.includes('--dry');

const AUTH = { requiresAuthentication: true };
const NOBODY = {}; // master key only

// Per class: the operations to change. Everything not listed keeps its current value.
// Rule of thumb: what the browser app writes directly needs "signed in"; what only server code
// (master key) writes gets "nobody".
const CHANGES = {
  // The app queries the current user via find, so: signed-in only, and other users' details hidden.
  _User: { find: AUTH, count: AUTH, protectedFields: { '*': ['email', 'username', 'name', 'phone'] } },
  // Profiles: rows are made by server code; only signed-in owners (ACL) may edit theirs.
  contracts_Users: { create: NOBODY, update: AUTH },
  // Saved signatures, initials and stamps: only through server functions (master key).
  contracts_Signature: { find: NOBODY, get: NOBODY, count: NOBODY, create: NOBODY, update: NOBODY, delete: NOBODY, addField: NOBODY },
  partners_TenantCredits: { find: AUTH, get: AUTH, create: AUTH, update: AUTH, addField: NOBODY },
  partners_DataFiles: { create: AUTH, addField: NOBODY },
  contracts_templateLinks: { create: AUTH, update: AUTH, delete: AUTH, addField: NOBODY },
  contracts_Contactbook: { create: AUTH, update: AUTH },

  contracts_Template: { create: AUTH, update: AUTH },
  contracts_Document: { create: AUTH, update: AUTH },
  // Not used by the app: no anonymous writes or schema changes.
  _Role: { create: NOBODY, update: NOBODY, delete: NOBODY, addField: NOBODY },
  Migration: { find: NOBODY, get: NOBODY, count: NOBODY, create: NOBODY, update: NOBODY, delete: NOBODY, addField: NOBODY },
  _Session: { addField: NOBODY },
};

const res = await fetch(`${BASE}/schemas`, { headers: H });
if (!res.ok) throw new Error(`schemas: ${res.status} ${await res.text()}`);
const { results } = await res.json();

for (const [cls, ops] of Object.entries(CHANGES)) {
  const schema = results.find((s) => s.className === cls);
  if (!schema) { console.log(`${cls}: not found, skipped`); continue; }
  const clp = structuredClone(schema.classLevelPermissions || {});
  const diffs = [];
  for (const [op, val] of Object.entries(ops)) {
    if (JSON.stringify(clp[op] || {}) !== JSON.stringify(val)) {
      diffs.push(`${op}: ${JSON.stringify(clp[op] || {})} -> ${JSON.stringify(val)}`);
      clp[op] = val;
    }
  }
  if (!diffs.length) { console.log(`${cls}: ok`); continue; }
  console.log(`${cls}: ${diffs.join('; ')}`);
  if (DRY) continue;
  const put = await fetch(`${BASE}/schemas/${cls}`, {
    method: 'PUT', headers: H, body: JSON.stringify({ className: cls, classLevelPermissions: clp }),
  });
  if (!put.ok) throw new Error(`${cls}: ${put.status} ${await put.text()}`);
}

// Fields TapPass adds. Clients may not change schemas, so they are created here with the master key.
// contracts_Contactbook.Language: the language of mails to this signer (nl, fr or en; hardening/mail-skin.mjs).
const FIELDS = { contracts_Contactbook: { Language: { type: 'String' } } };
for (const [cls, fields] of Object.entries(FIELDS)) {
  const schema = results.find((x) => x.className === cls);
  const missing = Object.fromEntries(Object.entries(fields).filter(([f]) => !schema?.fields?.[f]));
  if (!Object.keys(missing).length) { console.log(`${cls} fields: ok`); continue; }
  console.log(`${cls}: add fields ${Object.keys(missing).join(', ')}`);
  if (DRY) continue;
  const put = await fetch(`${BASE}/schemas/${cls}`, { method: 'PUT', headers: H, body: JSON.stringify({ className: cls, fields: missing }) });
  if (!put.ok) throw new Error(`${cls} fields: ${put.status} ${await put.text()}`);
}

// Records that upstream creates without an access list (anyone could write them by id).
// contracts_Users: each profile is readable/writable by its own user only (plus the org's admins
// are handled by OpenSign's own server code with the master key).
const users = await (await fetch(`${BASE}/classes/contracts_Users?limit=1000&keys=UserId,ACL`, { headers: H })).json();
for (const u of users.results || []) {
  const uid = u.UserId?.objectId;
  if (!uid || (u.ACL && Object.keys(u.ACL).length && !u.ACL['*'])) continue;
  console.log(`contracts_Users ${u.objectId}: ACL public -> owner ${uid}`);
  if (DRY) continue;
  const put = await fetch(`${BASE}/classes/contracts_Users/${u.objectId}`, {
    method: 'PUT', headers: H, body: JSON.stringify({ ACL: { [uid]: { read: true, write: true } } }),
  });
  if (!put.ok) throw new Error(`contracts_Users ${u.objectId}: ${put.status} ${await put.text()}`);
}
// Documents made before the 'otp-for-every-document' patch: switch the emailed code on, so
// getDocument and the signing page never show them without a login.
const where = encodeURIComponent(JSON.stringify({ IsEnableOTP: { $ne: true }, Type: { $ne: 'Folder' } }));
const docs = await (await fetch(`${BASE}/classes/contracts_Document?limit=1000&keys=objectId&where=${where}`, { headers: H })).json();
for (const d of docs.results || []) {
  console.log(`contracts_Document ${d.objectId}: IsEnableOTP -> true`);
  if (DRY) continue;
  const put = await fetch(`${BASE}/classes/contracts_Document/${d.objectId}`, {
    method: 'PUT', headers: H, body: JSON.stringify({ IsEnableOTP: true }),
  });
  if (!put.ok) throw new Error(`contracts_Document ${d.objectId}: ${put.status} ${await put.text()}`);
}
console.log(DRY ? 'dry run: nothing changed' : 'done');
