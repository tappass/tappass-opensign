// TapPass Sign mail skin. Preloaded into the OpenSign server (NODE_OPTIONS=--import, see start-hardened.sh).
//
// OpenSign builds its mails in many places (server functions, the email adapter and the web app, which
// sends the signing request through sendmailv3), all in OpenSign's layout and words. Every one of them
// leaves through nodemailer's sendMail. This module wraps that one method and rebuilds each mail in the
// TapPass layout and voice (tappass-brand: Geist, ink and warm greys, one green, two-line headline with
// the second line in grey, verdict colours only with their word, no dashes, no emoji):
//
//   request    signing request (any mail with a /login/<id> signing link)
//   code       emailed 6-digit code (signer login, contact book, account deletion)
//   signed     one signer signed (to the sender)
//   completed  everyone signed (to all, with the signed PDF attached; its last pages are the certificate)
//   declined   a signer declined (to the sender)
//   other      anything else: the TapPass frame around the original text, OpenSign names removed
//
// Sender: "<name> via TapPass Sign" or "TapPass Sign", always from SMTP_USER_EMAIL. Every mail gets a
// real plain-text part. If anything here fails, the original mail is sent unchanged (logged).
// Logs never contain addresses, codes or document names.

const NODEMAILER = 'file:///usr/src/app/node_modules/nodemailer/dist/esm/nodemailer.js';
const APP_URL = 'https://sign.tappass.ai';
const LOGO = `${APP_URL}/brand/tappass-logo-full.png`;
const PRODUCT = 'TapPass Sign';

// tokens.json values (email clients do not read CSS variables)
const C = {
  ink: '#0E1210', body: '#4C524E', muted: '#5E6460', grey: '#9A9E9B', brandText: '#146430',
  surface: '#FFFFFF', stage: '#F3F3F1', sunk: '#FAFAF8', line: '#ECECE8', lineCard: '#E8E8E4',
  btnBg: '#0E1210', btnInk: '#FFFFFF',
  allow: ['#146430', '#EAF4ED', '#CFE5D6'], hold: ['#7A4A0C', '#FBF1E2', '#F0D9B5'], block: ['#A1302B', '#FBE9E8', '#F1CFCC'],
};
const FONT = `Geist,-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif`;

const esc = (v) => String(v ?? '').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;');
const unesc = (v) => String(v ?? '').replace(/&nbsp;/g, ' ').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const clean = (v, max = 200) => unesc(v).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
const first = (name) => clean(name).split(' ')[0] || clean(name);
const dayIn = (d, lang = 'en') => { const t = d ? new Date(d) : new Date(); return isNaN(t) ? '' : t.toLocaleDateString(LOCALE[lang] || 'en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'Europe/Brussels' }); };
const htmlOf = (data) => (typeof data.html === 'string' ? data.html : Buffer.isBuffer(data.html) ? data.html.toString('utf8') : '');
const scrub = (s) => String(s).replace(/OpenSign(™|&trade;|™)?\s*(Labs)?/gi, PRODUCT).replace(/Team TapPass Sign/gi, 'TapPass Sign');

// ---------- layout ----------

function chip([ink, bg, line], word) {
  return `<span style="display:inline-block;padding:4px 9px;border-radius:7px;background:${bg};border:1px solid ${line};color:${ink};font-size:12px;line-height:1.4;font-weight:500;white-space:nowrap">${esc(word)}</span>`;
}

function render(m) {
  const t = T[m.lang] || T.en;
  const P = 'class="pad" style="padding-left:40px;padding-right:40px;font-family:' + FONT + '"';
  const rows = [];
  rows.push(`<tr><td ${P.replace('style="', 'style="padding-top:32px;')}><img src="${LOGO}" alt="TapPass" width="132" style="display:block;width:132px;height:auto;border:0"></td></tr>`);
  if (m.h1) {
    rows.push(`<tr><td ${P.replace('style="', 'style="padding-top:28px;')}>` +
      (m.eyebrow ? `<div style="font-size:14px;line-height:1.4;font-weight:500;color:${C.brandText}">${esc(m.eyebrow)}</div>` : '') +
      `<div class="h1" style="font-size:32px;line-height:1.1;font-weight:400;letter-spacing:-1.2px;color:${C.ink};margin-top:10px">${esc(m.h1[0])}<br><span style="color:${C.grey}">${esc(m.h1[1])}</span></div>` +
      (m.lead ? `<p style="font-size:16px;line-height:1.55;color:${C.body};margin:18px 0 0 0">${m.lead}</p>` : '') +
      `</td></tr>`);
  }
  if (m.code) {
    rows.push(`<tr><td ${P.replace('style="', 'style="padding-top:24px;')}><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:${C.stage};border-radius:14px"><tr><td align="center" style="padding:26px 18px;font-family:${FONT};font-size:40px;line-height:1;font-weight:500;letter-spacing:10px;color:${C.ink};font-variant-numeric:tabular-nums">${esc(m.code)}</td></tr></table></td></tr>`);
  }
  if (m.card) {
    const k = m.card;
    rows.push(`<tr><td ${P.replace('style="', 'style="padding-top:24px;')}><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:${C.stage};border-radius:14px"><tr><td style="padding:16px">` +
      `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:${C.surface};border:1px solid ${C.lineCard};border-radius:12px;font-family:${FONT}">` +
      `<tr><td style="padding:16px 18px 0 18px;font-size:17px;line-height:1.35;font-weight:500;letter-spacing:-0.2px;color:${C.ink}">${esc(k.title)}</td>` +
      `<td align="right" valign="top" width="1" style="padding:16px 18px 0 8px;white-space:nowrap">${k.chip ? chip(k.chip[0], k.chip[1]) : ''}</td></tr>` +
      (k.meta || []).filter(Boolean).map((x) => `<tr><td colspan="2" style="padding:4px 18px 0 18px;font-size:13px;line-height:1.5;color:${C.muted}">${esc(x)}</td></tr>`).join('') +
      (k.note ? `<tr><td colspan="2" style="padding:12px 18px 0 18px"><div style="background:${C.sunk};border:1px solid ${C.line};border-radius:10px;padding:10px 12px;font-size:14px;line-height:1.5;color:${C.body}">${esc(k.note)}</div></td></tr>` : '') +
      `<tr><td colspan="2" style="padding:0 0 16px 0;font-size:0;line-height:0">&nbsp;</td></tr></table></td></tr></table></td></tr>`);
  }
  if (m.html) rows.push(`<tr><td ${P.replace('style="', 'style="padding-top:24px;font-size:15px;line-height:1.6;color:' + C.body + ';')}>${m.html}</td></tr>`);
  if (m.button) {
    rows.push(`<tr><td ${P.replace('style="', 'style="padding-top:28px;')}><table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr><td style="background:${C.btnBg};border-radius:12px"><a href="${esc(m.button.url)}" target="_blank" style="display:inline-block;padding:14px 22px;font-family:${FONT};font-size:15px;line-height:1;font-weight:500;color:${C.btnInk};text-decoration:none">${esc(m.button.label)}</a></td></tr></table>` +
      `<p style="font-size:12px;line-height:1.6;color:${C.muted};margin:14px 0 0 0;word-break:break-all">${esc(t.fallback)} <a href="${esc(m.button.url)}" style="color:${C.brandText}">${esc(m.button.url)}</a></p></td></tr>`);
  }
  for (const p of m.after || []) rows.push(`<tr><td ${P.replace('style="', 'style="padding-top:16px;font-size:14px;line-height:1.6;color:' + C.body + ';')}>${p}</td></tr>`);
  rows.push(`<tr><td class="pad" style="padding:28px 40px 32px 40px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td style="border-top:1px solid ${C.line};padding-top:20px;font-family:${FONT};font-size:12px;line-height:1.6;color:${C.muted}">` +
    (m.reason ? `${esc(m.reason)}<br>` : '') +
    `${esc(t.footer)} · <a href="${APP_URL}" style="color:${C.muted}">sign.tappass.ai</a></td></tr></table></td></tr>`);

  return `<!doctype html><html lang="${m.lang || 'en'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light"><title>${esc(m.subject)}</title>` +
    `<link href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600&display=swap" rel="stylesheet">` +
    `<style>a{color:${C.brandText}}@media (max-width:620px){.wrap{width:100%!important}.pad{padding-left:24px!important;padding-right:24px!important}.h1{font-size:28px!important}}</style></head>` +
    `<body style="margin:0;padding:0;background:${C.stage}">` +
    `<div style="display:none;max-height:0;overflow:hidden;mso-hide:all">${esc(m.preheader || '')}&#847;&zwnj;&nbsp;&#847;&zwnj;&nbsp;&#847;&zwnj;&nbsp;</div>` +
    `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:${C.stage}"><tr><td align="center" style="padding:32px 12px">` +
    `<table role="presentation" class="wrap" width="600" cellpadding="0" cellspacing="0" border="0" style="width:100%;max-width:600px;background:${C.surface};border-radius:18px">${rows.join('')}</table>` +
    `</td></tr></table></body></html>`;
}

function textOf(m) {
  const t = T[m.lang] || T.en;
  const strip = (h) => unesc(String(h).replace(/<br\s*\/?>/gi, '\n').replace(/<\/p>/gi, '\n\n').replace(/<a [^>]*href="([^"]+)"[^>]*>(.*?)<\/a>/gi, '$2 ($1)').replace(/<[^>]+>/g, '')).replace(/\n{3,}/g, '\n\n').trim();
  const out = [];
  if (m.h1) out.push(`${m.h1[0]} ${m.h1[1]}`);
  if (m.lead) out.push(strip(m.lead));
  if (m.code) out.push(`${t.yourCode}: ${m.code}`);
  if (m.card) out.push([m.card.title, m.card.chip?.[1], ...(m.card.meta || []), m.card.note].filter(Boolean).join('\n'));
  if (m.html) out.push(strip(m.html));
  if (m.button) out.push(`${m.button.label}: ${m.button.url}`);
  for (const p of m.after || []) out.push(strip(p));
  out.push(`${m.reason ? m.reason + '\n' : ''}${t.footerText} ${APP_URL}`);
  return out.join('\n\n');
}

// ---------- kinds ----------

async function lookupRequest(docId, contactId) {
  const P = globalThis.Parse;
  if (!P) return {};
  const out = {};
  try {
    const q = new P.Query('contracts_Document');
    q.include('ExtUserPtr');
    const d = await q.get(docId, { useMasterKey: true });
    const owner = d.get('ExtUserPtr');
    out.doc = d.get('Name');
    out.note = d.get('Note');
    out.due = d.get('ExpiryDate')?.iso || d.get('ExpiryDate');
    out.sender = d.get('SenderName') || owner?.get('Name');
    out.senderMail = d.get('SenderMail') || owner?.get('Email');
    out.company = owner?.get('Company');
  } catch {}
  try {
    if (contactId) {
      const c = await new P.Query('contracts_Contactbook').get(contactId, { useMasterKey: true });
      out.recipient = c.get('Name');
    }
  } catch {}
  return out;
}

// ---------- languages ----------
// The language of a mail: the contact's Language field (nl, fr or en; set with the MCP add_contact or
// in the database), else the domain (.nl, .fr), else MAIL_DEFAULT_LANGUAGE (default en). A mail with
// several recipients in different languages falls back to the default.

const LANGS = ['en', 'nl', 'fr'];
const LOCALE = { en: 'en-GB', nl: 'nl-BE', fr: 'fr-BE' };
const DEFAULT_LANG = LANGS.includes(process.env.MAIL_DEFAULT_LANGUAGE) ? process.env.MAIL_DEFAULT_LANGUAGE : 'en';
const addressesOf = (v) => [...new Set((JSON.stringify(v ?? '').match(/[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []).map((a) => a.toLowerCase()))];

async function contactLang({ contactId, email }) {
  const P = globalThis.Parse;
  if (!P) return null;
  try {
    if (contactId) {
      const l = (await new P.Query('contracts_Contactbook').get(contactId, { useMasterKey: true })).get('Language');
      if (LANGS.includes(l)) return l;
    }
    if (email) {
      const q = new P.Query('contracts_Contactbook');
      q.equalTo('Email', email); q.containedIn('Language', LANGS); q.descending('updatedAt');
      const l = (await q.first({ useMasterKey: true }))?.get('Language');
      if (LANGS.includes(l)) return l;
    }
  } catch {}
  return null;
}

async function langFor(emails, contactId) {
  const found = new Set();
  for (const [i, email] of emails.entries()) {
    const l = (await contactLang({ contactId: i === 0 ? contactId : '', email })) ||
      (/\.nl$/.test(email) ? 'nl' : /\.fr$/.test(email) ? 'fr' : DEFAULT_LANG);
    found.add(l);
  }
  return found.size === 1 ? [...found][0] : DEFAULT_LANG;
}

// The words, per language. TapPass voice: plain, short, no dashes; formal "u" and "vous".
const T = {
  en: {
    someone: 'Someone', yourDoc: 'your document', yourMail: 'your email address', aSigner: 'A signer',
    fallback: 'Button not working? Open this link:', yourCode: 'Your code', footer: 'TapPass Sign by TapPass · Cogniqor BV · Deurne, Belgium',
    footerText: 'TapPass Sign by TapPass, Cogniqor BV, Deurne, Belgium.',
    request: {
      subject: (d) => `Please sign "${d}"`,
      pre: (s, d, due) => `${s} sent you "${d}" to sign${due ? `, by ${due}` : ''}.`,
      eyebrow: 'Signature request', h1: (f) => [`${f} asks you to sign.`, 'One document is waiting for you.'],
      lead: (n, s, co) => `Hi ${n || 'there'}, ${s}${co ? ` from ${co}` : ''} sent you a document to read and sign.`,
      chip: 'Waiting for you', from: (s) => `From ${s}`, by: (due) => `Sign by ${due}`, note: (f, x) => `Note from ${f}: ${x}`,
      button: 'Review and sign', code: (m) => `To check that it is you, we first send a 6-digit code to ${m}.`,
      reply: (f) => `Questions about the document? Reply to this email to reach ${f}.`,
      reason: (s) => `You get this email because ${s} asked you to sign a document with TapPass Sign.`,
    },
    code: {
      subject: (del) => (del ? 'Your TapPass Sign code to delete your account' : 'Your TapPass Sign code'),
      pre: 'It works once, for 15 minutes.', eyebrow: (del) => (del ? 'Account deletion' : 'Sign-in code'),
      h1: ['Here is your code.', 'It works once, for 15 minutes.'],
      lead: (del) => (del ? 'Type this code in TapPass Sign to confirm that you want to delete your account.' : 'Type this code in TapPass Sign to continue.'),
      after: "Didn't ask for a code? Ignore this email. Nobody gets in without it.",
      reason: 'You get this email because someone asked for a TapPass Sign code for this address.',
    },
    completed: {
      subject: (d) => `Everyone signed "${d}"`, pre: 'The signed PDF is attached, with the completion certificate as its last pages.',
      eyebrow: 'Completed', h1: ['Everyone has signed.', 'Your copy is attached.'],
      lead: 'All signers have signed. The signed PDF is attached to this email. Its last pages are the completion certificate.',
      chip: 'Completed', on: (x) => `Completed on ${x}`, files: (x) => `Attached: ${x}`,
      after: 'The PDF carries the digital signature of Cogniqor BV, so any later change to the document or the certificate shows in your PDF reader. The certificate records who signed and when.',
      reason: 'You get this email because you took part in signing this document with TapPass Sign.',
    },
    signed: {
      subject: (w, d) => `${w} signed "${d}"`, pre: 'The others still have to sign.', eyebrow: 'Signature received',
      h1: (f) => [`${f} signed.`, 'The others still have to sign.'], chip: 'Signed', by: (w) => `Signed by ${w}`,
      button: 'View the document', reason: 'You get this email because you sent this document with TapPass Sign.',
    },
    declined: {
      subject: (w, d) => `${w} declined "${d}"`, why: (r) => `Reason: ${r}`, pre: 'Nobody else can sign this document now.',
      eyebrow: 'Declined', h1: (f) => [`${f} declined to sign.`, 'Nobody else can sign it now.'], chip: 'Declined',
      by: (w) => `Declined by ${w}`, button: 'View the document', after: 'To go ahead, send a new request from TapPass Sign.',
      reason: 'You get this email because you sent this document with TapPass Sign.',
    },
  },
  nl: {
    someone: 'Iemand', yourDoc: 'uw document', yourMail: 'uw e-mailadres', aSigner: 'Een ondertekenaar',
    fallback: 'Werkt de knop niet? Open deze link:', yourCode: 'Uw code', footer: 'TapPass Sign van TapPass · Cogniqor BV · Deurne, België',
    footerText: 'TapPass Sign van TapPass, Cogniqor BV, Deurne, België.',
    request: {
      subject: (d) => `Wilt u "${d}" ondertekenen?`,
      pre: (s, d, due) => `${s} stuurde u "${d}" om te ondertekenen${due ? `, uiterlijk op ${due}` : ''}.`,
      eyebrow: 'Verzoek tot ondertekening', h1: (f) => [`${f} vraagt u te ondertekenen.`, 'Er wacht één document op u.'],
      lead: (n, s, co) => `${n ? `Beste ${n}` : 'Goedendag'}, ${s}${co ? ` van ${co}` : ''} stuurde u een document om te lezen en te ondertekenen.`,
      chip: 'Wacht op u', from: (s) => `Van ${s}`, by: (due) => `Onderteken uiterlijk op ${due}`, note: (f, x) => `Bericht van ${f}: ${x}`,
      button: 'Bekijken en ondertekenen', code: (m) => `Om te controleren dat u het bent, sturen we eerst een code van 6 cijfers naar ${m}.`,
      reply: (f) => `Vragen over het document? Beantwoord deze e-mail om ${f} te bereiken.`,
      reason: (s) => `U ontvangt deze e-mail omdat ${s} u vroeg een document te ondertekenen met TapPass Sign.`,
    },
    code: {
      subject: (del) => (del ? 'Uw TapPass Sign-code om uw account te verwijderen' : 'Uw TapPass Sign-code'),
      pre: 'Eén keer geldig, 15 minuten lang.', eyebrow: (del) => (del ? 'Account verwijderen' : 'Aanmeldcode'),
      h1: ['Hier is uw code.', 'Eén keer geldig, 15 minuten lang.'],
      lead: (del) => (del ? 'Typ deze code in TapPass Sign om te bevestigen dat u uw account wilt verwijderen.' : 'Typ deze code in TapPass Sign om verder te gaan.'),
      after: 'Geen code gevraagd? Negeer deze e-mail. Zonder de code komt niemand binnen.',
      reason: 'U ontvangt deze e-mail omdat iemand een TapPass Sign-code vroeg voor dit adres.',
    },
    completed: {
      subject: (d) => `Iedereen heeft "${d}" ondertekend`, pre: 'De ondertekende pdf zit in bijlage, met het voltooiingscertificaat als laatste pagina\'s.',
      eyebrow: 'Voltooid', h1: ['Iedereen heeft ondertekend.', 'Uw exemplaar zit in bijlage.'],
      lead: 'Alle ondertekenaars hebben ondertekend. De ondertekende pdf zit in bijlage bij deze e-mail. De laatste pagina\'s zijn het voltooiingscertificaat.',
      chip: 'Voltooid', on: (x) => `Voltooid op ${x}`, files: (x) => `Bijlagen: ${x}`,
      after: 'De pdf draagt de digitale handtekening van Cogniqor BV. Elke latere wijziging aan het document of het certificaat is dus zichtbaar in uw pdf-lezer. Het certificaat legt vast wie wanneer ondertekende.',
      reason: 'U ontvangt deze e-mail omdat u meewerkte aan de ondertekening van dit document met TapPass Sign.',
    },
    signed: {
      subject: (w, d) => `${w} heeft "${d}" ondertekend`, pre: 'De anderen moeten nog ondertekenen.', eyebrow: 'Handtekening ontvangen',
      h1: (f) => [`${f} heeft ondertekend.`, 'De anderen moeten nog ondertekenen.'], chip: 'Ondertekend', by: (w) => `Ondertekend door ${w}`,
      button: 'Document bekijken', reason: 'U ontvangt deze e-mail omdat u dit document verstuurde met TapPass Sign.',
    },
    declined: {
      subject: (w, d) => `${w} weigerde "${d}" te ondertekenen`, why: (r) => `Reden: ${r}`, pre: 'Niemand anders kan dit document nu nog ondertekenen.',
      eyebrow: 'Geweigerd', h1: (f) => [`${f} weigerde te ondertekenen.`, 'Niemand anders kan het nu nog ondertekenen.'], chip: 'Geweigerd',
      by: (w) => `Geweigerd door ${w}`, button: 'Document bekijken', after: 'Wilt u verder? Stuur dan een nieuw verzoek vanuit TapPass Sign.',
      reason: 'U ontvangt deze e-mail omdat u dit document verstuurde met TapPass Sign.',
    },
  },
  fr: {
    someone: "Quelqu'un", yourDoc: 'votre document', yourMail: 'votre adresse e-mail', aSigner: 'Un signataire',
    fallback: 'Le bouton ne fonctionne pas ? Ouvrez ce lien :', yourCode: 'Votre code', footer: 'TapPass Sign par TapPass · Cogniqor BV · Deurne, Belgique',
    footerText: 'TapPass Sign par TapPass, Cogniqor BV, Deurne, Belgique.',
    request: {
      subject: (d) => `Merci de signer « ${d} »`,
      pre: (s, d, due) => `${s} vous a envoyé « ${d} » à signer${due ? `, avant le ${due}` : ''}.`,
      eyebrow: 'Demande de signature', h1: (f) => [`${f} vous invite à signer.`, 'Un document vous attend.'],
      lead: (n, s, co) => `Bonjour${n ? ` ${n}` : ''}, ${s}${co ? ` de ${co}` : ''} vous a envoyé un document à lire et à signer.`,
      chip: 'À signer', from: (s) => `Envoyé par ${s}`, by: (due) => `À signer avant le ${due}`, note: (f, x) => `Message de ${f} : ${x}`,
      button: 'Lire et signer', code: (m) => `Pour vérifier qu'il s'agit bien de vous, nous envoyons d'abord un code à 6 chiffres à ${m}.`,
      reply: (f) => `Une question sur le document ? Répondez à cet e-mail pour joindre ${f}.`,
      reason: (s) => `Vous recevez cet e-mail parce que ${s} vous a demandé de signer un document avec TapPass Sign.`,
    },
    code: {
      subject: (del) => (del ? 'Votre code TapPass Sign pour supprimer votre compte' : 'Votre code TapPass Sign'),
      pre: 'Valable une fois, pendant 15 minutes.', eyebrow: (del) => (del ? 'Suppression du compte' : 'Code de connexion'),
      h1: ['Voici votre code.', 'Valable une fois, pendant 15 minutes.'],
      lead: (del) => (del ? 'Saisissez ce code dans TapPass Sign pour confirmer la suppression de votre compte.' : 'Saisissez ce code dans TapPass Sign pour continuer.'),
      after: "Vous n'avez pas demandé de code ? Ignorez cet e-mail. Personne n'entre sans ce code.",
      reason: "Vous recevez cet e-mail parce que quelqu'un a demandé un code TapPass Sign pour cette adresse.",
    },
    completed: {
      subject: (d) => `Tout le monde a signé « ${d} »`, pre: 'Le PDF signé est joint ; ses dernières pages sont le certificat de signature.',
      eyebrow: 'Terminé', h1: ['Tout le monde a signé.', 'Votre exemplaire est joint.'],
      lead: 'Tous les signataires ont signé. Le PDF signé est joint à cet e-mail. Ses dernières pages sont le certificat de signature.',
      chip: 'Terminé', on: (x) => `Terminé le ${x}`, files: (x) => `Pièces jointes : ${x}`,
      after: 'Le PDF porte la signature numérique de Cogniqor BV : toute modification ultérieure du document ou du certificat apparaît dans votre lecteur PDF. Le certificat indique qui a signé et quand.',
      reason: 'Vous recevez cet e-mail parce que vous avez participé à la signature de ce document avec TapPass Sign.',
    },
    signed: {
      subject: (w, d) => `${w} a signé « ${d} »`, pre: 'Les autres doivent encore signer.', eyebrow: 'Signature reçue',
      h1: (f) => [`${f} a signé.`, 'Les autres doivent encore signer.'], chip: 'Signé', by: (w) => `Signé par ${w}`,
      button: 'Voir le document', reason: 'Vous recevez cet e-mail parce que vous avez envoyé ce document avec TapPass Sign.',
    },
    declined: {
      subject: (w, d) => `${w} a refusé de signer « ${d} »`, why: (r) => `Motif : ${r}`, pre: 'Plus personne ne peut signer ce document.',
      eyebrow: 'Refusé', h1: (f) => [`${f} a refusé de signer.`, 'Plus personne ne peut le signer.'], chip: 'Refusé',
      by: (w) => `Refusé par ${w}`, button: 'Voir le document', after: 'Pour continuer, envoyez une nouvelle demande depuis TapPass Sign.',
      reason: 'Vous recevez cet e-mail parce que vous avez envoyé ce document avec TapPass Sign.',
    },
  },
};

async function build(data) {
  const html = htmlOf(data);
  const subject = clean(data.subject, 300);
  const to = addressesOf(data.to);

  // request: a signing link /login/<base64 of docId/email/contactId>
  const link = html.match(/https?:\/\/[^"'\s<>]+\/login\/([A-Za-z0-9+/=_-]{8,})/);
  if (link) {
    let docId = '', email = '', contactId = '';
    try { [docId, email, contactId] = Buffer.from(link[1], 'base64').toString('utf8').split('/'); } catch {}
    const lang = await langFor(email ? [email.toLowerCase()] : to, contactId);
    const t = T[lang], r = t.request, day = (d) => dayIn(d, lang);
    const info = docId ? await lookupRequest(docId, contactId) : {};
    const doc = clean(info.doc || (subject.match(/sign\s+"?(.+?)"?$/i)?.[1]) || t.yourDoc, 160);
    const sender = clean(info.sender || '', 80) || t.someone;
    const due = info.due ? day(info.due) : '';
    // ?lng= makes the web app open in the same language (patch-opensign-client.mjs: lang-from-link)
    const url = link[0].replace(/^http:/, 'https:') + (link[0].includes('?') ? '&' : '?') + `lng=${lang}`;
    return {
      kind: 'request', lang, fromName: `${sender} via ${PRODUCT}`, replyTo: info.senderMail,
      subject: r.subject(doc), preheader: r.pre(sender, doc, due), eyebrow: r.eyebrow, h1: r.h1(first(sender)),
      lead: esc(r.lead(first(info.recipient || ''), sender, info.company ? clean(info.company, 80) : '')),
      card: { title: doc, chip: [C.hold, r.chip], meta: [r.from(sender), due && r.by(due)], note: info.note ? r.note(first(sender), clean(info.note, 400)) : '' },
      button: { label: r.button, url },
      after: [esc(r.code(email || t.yourMail)), info.senderMail ? esc(r.reply(first(sender))) : ''].filter(Boolean),
      reason: r.reason(sender),
    };
  }

  // code: OpenSign's code mails ("Your ... OTP", "OTP for Deletion ...")
  if (/\bOTP\b/i.test(subject)) {
    const code = (unesc(html.replace(/<[^>]+>/g, ' ')).match(/\b(\d{4,8})\b/) || [])[1];
    if (code) {
      const lang = await langFor(to);
      const k = T[lang].code, del = /delet/i.test(subject);
      return {
        kind: 'code', lang, fromName: PRODUCT, subject: k.subject(del), preheader: k.pre, eyebrow: k.eyebrow(del),
        h1: k.h1, lead: esc(k.lead(del)), code, after: [esc(k.after)], reason: k.reason,
      };
    }
  }

  // completed: "Document "X" has been signed by all parties"
  let m = subject.match(/^Document "(.+)" has been signed by all parties$/);
  if (m) {
    const lang = await langFor(to);
    const k = T[lang].completed, doc = clean(m[1], 160);
    const files = (data.attachments || []).map((a) => clean(a.filename || '', 120)).filter(Boolean);
    return {
      kind: 'completed', lang, fromName: PRODUCT, subject: k.subject(doc), preheader: k.pre, eyebrow: k.eyebrow, h1: k.h1,
      lead: esc(k.lead), card: { title: doc, chip: [C.allow, k.chip], meta: [k.on(dayIn(null, lang)), files.length ? k.files(files.join(', ')) : ''] },
      after: [esc(k.after)], reason: k.reason,
    };
  }

  // signed by one: "Document "X" has been signed by NAME"
  m = subject.match(/^Document "(.+)" has been signed by (.+)$/);
  if (m) {
    const lang = await langFor(to);
    const k = T[lang].signed, doc = clean(m[1], 160), who = clean(m[2], 80);
    const mail = clean((html.match(/&quot;([^&<>\s]+@[^&<>\s]+)&quot;/) || [])[1] || '', 120);
    const view = (html.match(/href=['"]([^'"]*\/recipientSignPdf\/[^'"]+)['"]/) || [])[1];
    return {
      kind: 'signed', lang, fromName: PRODUCT, subject: k.subject(who, doc), preheader: k.pre, eyebrow: k.eyebrow, h1: k.h1(first(who)),
      card: { title: doc, chip: [C.allow, k.chip], meta: [k.by(`${who}${mail ? ` (${mail})` : ''}`), dayIn(null, lang)] },
      button: view ? { label: k.button, url: unesc(view).replace(/^http:/, 'https:') } : null, reason: k.reason,
    };
  }

  // declined: "Document "X" has been declined by NAME"
  m = subject.match(/^Document "(.+)" has been declined by (.*)$/);
  if (m) {
    const lang = await langFor(to);
    const t = T[lang], k = t.declined, doc = clean(m[1], 160), who = clean(m[2], 80) || t.aSigner;
    const mail = clean((html.match(/&quot;([^&<>\s]+@[^&<>\s]+)&quot;/) || [])[1] || '', 120);
    const reason = clean((html.match(/Decline Reason:\s*(.*?)<\/p>/) || [])[1] || '', 400);
    const view = (html.match(/href=['"]([^'"]*\/recipientSignPdf\/[^'"]+)['"]/) || [])[1];
    return {
      kind: 'declined', lang, fromName: PRODUCT, subject: k.subject(who, doc),
      preheader: reason && reason !== 'Not specified' ? k.why(reason) : k.pre, eyebrow: k.eyebrow, h1: k.h1(first(who)),
      card: { title: doc, chip: [C.block, k.chip], meta: [k.by(`${who}${mail ? ` (${mail})` : ''}`), dayIn(null, lang)], note: reason ? k.why(reason) : '' },
      button: view ? { label: k.button, url: unesc(view).replace(/^http:/, 'https:') } : null,
      after: [esc(k.after)], reason: k.reason,
    };
  }

  // other: keep the text, drop OpenSign's logo, heading bar and complaint line, wrap in the TapPass frame
  let inner = (html.match(/<body[^>]*>([\s\S]*)<\/body>/i) || [null, html])[1];
  inner = inner
    .replace(/<img[^>]*>/gi, '')
    .replace(/<table role="presentation" width="600"[\s\S]*?Seal the Deal, Openly[\s\S]*?<\/table>\s*<\/td>\s*<\/tr>\s*<\/table>/i, '')
    .replace(/<p[^>]*>If you think this email is inappropriate or spam[\s\S]*?<\/p>/i, '')
    .replace(/<div style='padding:2px;font-family:system-ui;background-color:[^']*'><p[^>]*>([\s\S]*?)<\/p><\/div>/i, `<div style="font-size:20px;line-height:1.3;color:${C.ink};margin-bottom:8px">$1</div>`)
    .replace(/background(-color)?:\s*#?[0-9a-z]+;?/gi, '')
    .replace(/font-family:[^;'"]*;?/gi, '');
  return {
    kind: 'other', lang: 'en', fromName: PRODUCT,
    subject: scrub(subject).replace(/\s+[-–—]\s+/g, ': ') || PRODUCT,
    preheader: '',
    html: scrub(inner),
    reason: '',
  };
}

async function skin(data) {
  const m = await build(data);
  const address = process.env.SMTP_USER_EMAIL || 'sign@tappass.ai';
  data.from = { name: m.fromName, address };
  if (m.replyTo && !data.replyTo) data.replyTo = m.replyTo;
  data.subject = m.subject;
  data.html = render(m);
  data.text = textOf(m);
  console.log(`tappass-mail: styled ${m.kind} (${m.lang || 'en'})`);
  return data;
}

// ---------- test outbox ----------
// Mail whose recipients are all at .invalid addresses (RFC 2606: never deliverable) is not sent. It is
// written to TEST_OUTBOX inside the container (mode 600), so tests/browser-round.mjs can read the
// signing link and the code. Real recipients are never affected.
const TEST_OUTBOX = process.env.TAPPASS_TEST_OUTBOX || '/tmp/tappass-test-outbox';
function isTestMail(d) {
  const all = addressesOf([d.to, d.cc, d.bcc]);
  return all.length > 0 && all.every((a) => a.endsWith('.invalid'));
}
async function toOutbox(d, callback) {
  const fs = await import('node:fs');
  fs.mkdirSync(TEST_OUTBOX, { recursive: true, mode: 0o700 });
  const name = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}.json`;
  const body = { to: addressesOf(d.to), subject: d.subject, text: d.text, html: typeof d.html === 'string' ? d.html : '' };
  fs.writeFileSync(`${TEST_OUTBOX}/${name}`, JSON.stringify(body), { mode: 0o600 });
  console.log('tappass-mail: test address, kept in the test outbox (not sent)');
  const info = { messageId: `<${name}@test-outbox.invalid>`, accepted: body.to, rejected: [], response: '250 test outbox' };
  if (typeof callback === 'function') { callback(null, info); return undefined; }
  return info;
}

// ---------- hook ----------

try {
  const nm = await import(NODEMAILER);
  const proto = Object.getPrototypeOf(nm.createTransport({ jsonTransport: true }));
  if (!proto.__tappassSkin) {
    const send = proto.sendMail;
    proto.sendMail = function (data, callback) {
      const self = this;
      return skin(data || {})
        .catch((err) => { console.log(`tappass-mail: FALLBACK, sent unstyled (${err?.message || err})`); return data; })
        .then((d) => (isTestMail(d) ? toOutbox(d, callback) : send.call(self, d, callback)));
    };
    proto.__tappassSkin = true;
    if (process.argv[1]?.endsWith('/usr/src/app/index.js') || process.argv[1] === 'index.js') console.log('tappass-mail: skin active');
  }
} catch (err) {
  if (!String(err?.code).includes('MODULE_NOT_FOUND') && err?.code !== 'ERR_MODULE_NOT_FOUND') console.log(`tappass-mail: not active (${err?.message || err})`);
}

export { build, render, textOf, T };
