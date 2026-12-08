// TapPass security patches for the pinned OpenSign server image (audit 2026-12-07).
// Runs inside the server container at every start, before `npm start` (see start-hardened.sh).
//
// Each patch replaces one exact piece of upstream code. A patch that is already applied is
// skipped. If the upstream text is not found exactly once (a new image), this script exits
// non-zero and the server does NOT start: fail closed, never run unpatched by accident.

import fs from 'node:fs';

const APP = '/usr/src/app';
const MARK = '/*tappass-patch*/';

const PATCHES = [
  {
    id: 'master-key-ips',
    why: 'master key only from the server itself and the SSO bridge (10.231.47.3)',
    file: 'index.js',
    find: "masterKeyIps: ['0.0.0.0/0', '::/0'], // '::1'",
    replace: `masterKeyIps: ['127.0.0.1', '::1', '::ffff:127.0.0.1', '10.231.47.3', '::ffff:10.231.47.3'], ${MARK}`,
  },
  // OpenSign 3.3.1 moved the signer code login into emailOtp.js: secure random, a lockout after 5 wrong
  // codes, a 10-minute expiry and no code in the log. Still 4 digits, and a code worked again until it
  // expired. These three patches keep the TapPass rules: 6 digits, 15 minutes, once.
  {
    id: 'otp-6-digits',
    why: 'signer login codes: 6 digits (secure random, as upstream)',
    file: 'cloud/parsefunction/emailOtp.js',
    find: '    code = randomInt(1000, 10000);',
    replace: `    code = randomInt(100000, 1000000); ${MARK}`,
  },
  {
    id: 'otp-6-digits-check',
    why: 'the login code check accepts the 6-digit code',
    file: 'cloud/parsefunction/emailOtp.js',
    find: 'challenge.email === email && /^\\d{4}$/.test(otpText) && Number(otpText) === challenge.code;',
    replace: `challenge.email === email && /^\\d{6}$/.test(otpText) && Number(otpText) === challenge.code; ${MARK}`,
  },
  {
    id: 'otp-15-minutes',
    why: 'a login code is valid for 15 minutes (the mails say so)',
    file: 'cloud/parsefunction/emailOtp.js',
    find: 'const OTP_EXPIRY_MS = 10 * 60 * 1000;',
    replace: `const OTP_EXPIRY_MS = 15 * 60 * 1000; ${MARK}`,
  },
  {
    id: 'otp-single-use',
    why: 'a login code works once: a match removes it (the save is atomic, so two requests cannot both use it)',
    file: 'cloud/parsefunction/emailOtp.js',
    find: '      code: challenge.code,\n      expiresAt,\n      attempts: nextAttempts,',
    replace: `      code: matches ? null : challenge.code, ${MARK}\n      expiresAt,\n      attempts: nextAttempts,`,
  },
  {
    id: 'contactbook-otp-6-digits',
    why: 'contact-book sign-up codes: 6 digits, secure random',
    file: 'cloud/parsefunction/ContactBookSignupOtp.js',
    find: 'let code = Math.floor(1000 + Math.random() * 9000);',
    replace: `let code = (await import('node:crypto')).randomInt(100000, 1000000); ${MARK}`,
  },
  {
    id: 'contactbook-otp-6-digits-check',
    why: 'the contact-book code check accepts the 6-digit code (it required 4 digits, so this sign-up was broken)',
    file: 'cloud/parsefunction/ContactBookSignupOtp.js',
    find: "  if (!/^\\d{4}$/.test(otp)) {\n    await recordEmailOtpFailure(email);\n    throw new Parse.Error(Parse.Error.INVALID_ARGUMENT, 'Enter the four-digit verification code.');",
    replace: `  if (!/^\\d{6}$/.test(otp)) { ${MARK}\n    await recordEmailOtpFailure(email);\n    throw new Parse.Error(Parse.Error.INVALID_ARGUMENT, 'Enter the six-digit verification code.');`,
  },
  {
    id: 'sign-only-as-yourself',
    why: 'signPdf needs a login, and signs only for the logged-in signer (or the owner of a self-sign document)',
    file: 'cloud/parsefunction/pdf/PDF.js',
    find: '    const _resDoc = resDoc?.toJSON();\n    let signUser;',
    replace:
      `    ${MARK}\n` +
      `    if (!req?.user) {\n` +
      `      throw new Parse.Error(Parse.Error.INVALID_SESSION_TOKEN, 'User is not authenticated.');\n` +
      `    }\n` +
      `    {\n` +
      `      const tpDoc = resDoc.toJSON();\n` +
      `      if (reqUserId) {\n` +
      `        const tpSigner = (tpDoc.Signers || []).find(x => x.objectId === reqUserId);\n` +
      `        if (!tpSigner || tpSigner?.UserId?.objectId !== req.user.id) {\n` +
      `          throw new Parse.Error(Parse.Error.OPERATION_FORBIDDEN, 'You can only sign as yourself.');\n` +
      `        }\n` +
      `      } else if (tpDoc?.CreatedBy?.objectId !== req.user.id) {\n` +
      `        throw new Parse.Error(Parse.Error.OPERATION_FORBIDDEN, 'You can only sign your own document.');\n` +
      `      }\n` +
      `    }\n` +
      `    const _resDoc = resDoc?.toJSON();\n    let signUser;`,
  },
  {
    id: 'otp-for-every-document',
    why: 'every document asks signers for an emailed code, so every signer has a verified login',
    file: 'cloud/main.js',
    find: "Parse.Cloud.beforeSave('contracts_Document', DocumentBeforesave);",
    replace:
      `Parse.Cloud.beforeSave('contracts_Document', async (request) => { ${MARK}\n` +
      `  if (request.object.get('Type') !== 'Folder') request.object.set('IsEnableOTP', true);\n` +
      `  return DocumentBeforesave(request);\n` +
      `});`,
  },
  {
    id: 'mail-needs-login',
    // The web app sends its login in a 'sessionToken' header (not X-Parse-Session-Token), so Parse
    // leaves req.user empty: check that header against the live sessions as well.
    why: 'sendmailv3 is not an open mail relay: a login (either header), the master key, or a call from the server itself',
    file: 'cloud/parsefunction/sendMailv3.js',
    find: 'async function sendmailv3(req) {',
    replace:
      `async function sendmailv3(req) { ${MARK}\n` +
      `  if (!req.user && !req.master && !['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.ip)) {\n` +
      `    const tok = String(req.headers?.sessiontoken || '');\n` +
      `    const ses = tok ? await new Parse.Query('_Session').equalTo('sessionToken', tok).greaterThan('expiresAt', new Date()).first({ useMasterKey: true }) : null;\n` +
      `    if (!ses || !ses.get('user')) {\n` +
      `      throw new Parse.Error(Parse.Error.INVALID_SESSION_TOKEN, 'User is not authenticated.');\n` +
      `    }\n` +
      `  }`,
  },
  {
    id: 'decline-needs-login',
    why: 'declining a document needs a login',
    file: 'cloud/parsefunction/declinedocument.js',
    find: 'export default async function declinedocument(request) {',
    replace:
      `export default async function declinedocument(request) { ${MARK}\n` +
      `  if (!request.user) {\n` +
      `    throw new Parse.Error(Parse.Error.INVALID_SESSION_TOKEN, 'User is not authenticated.');\n` +
      `  }`,
  },
  {
    id: 'fileupload-needs-login',
    why: 'fileupload hands out signed file links: only for logged-in users',
    file: 'cloud/parsefunction/fileUpload.js',
    find: 'export default async function fileUpload(request) {',
    replace:
      `export default async function fileUpload(request) { ${MARK}\n` +
      `  if (!request.user && !request.master) {\n` +
      `    throw new Parse.Error(Parse.Error.INVALID_SESSION_TOKEN, 'User is not authenticated.');\n` +
      `  }`,
  },
  {
    id: 'app-name-tappass',
    why: 'the product name the server reports to the web app (titles, logo lookup) is TapPass Sign',
    file: 'Utils.js',
    find: "export const appName = 'OpenSign™';",
    replace: `export const appName = 'TapPass Sign'; ${MARK}`,
  },
];

let failed = false;
const byFile = new Map();
for (const p of PATCHES) {
  const path = `${APP}/${p.file}`;
  let src = byFile.get(path) ?? fs.readFileSync(path, 'utf8');
  const doneMarker = p.replace.split('\n')[0];
  if (src.includes(doneMarker)) {
    console.log(`tappass-patch: ${p.id}: already applied`);
  } else {
    const count = src.split(p.find).length - 1;
    if (count !== 1) {
      console.error(`tappass-patch: FATAL: ${p.id}: expected the upstream text once in ${p.file}, found ${count}`);
      failed = true;
      continue;
    }
    src = src.replace(p.find, () => p.replace);
    console.log(`tappass-patch: ${p.id}: applied (${p.why})`);
  }
  byFile.set(path, src);
}
if (failed) {
  console.error('tappass-patch: not starting OpenSign with an unknown security state. Check hardening/patch-opensign.mjs against the new image.');
  process.exit(1);
}
for (const [path, src] of byFile) fs.writeFileSync(path, src);
console.log('tappass-patch: all patches in place');
