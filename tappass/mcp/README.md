# TapPass Sign MCP

Two ways in, with the same tools (`tools.mjs`):

| | Address | For | Acts as |
|---|---|---|---|
| Remote (`remote.mjs`) | `https://sign.tappass.ai/mcp` | claude.ai (web, desktop, phone), Claude Code | the person who signed in with Google |
| Local (`server.mjs`) | stdio, this machine only | Claude Code here | the account in `~/.config/tappass-sign-mcp/session` |

An MCP server for Claude that reads and prepares documents in TapPass Sign (OpenSign).
It **cannot send, sign or delete**. It only makes drafts, with the signature fields already placed.
A person opens the draft link, checks the fields and presses Send.

## Tools

| Tool | What it does |
|------|--------------|
| `whoami` | The account the MCP works as |
| `list_documents` | Documents by status: drafts, in_progress, need_my_signature, completed, declined, expired |
| `get_document` | One document with signers and their status |
| `signing_status` | Open requests, oldest first: who signed, who opened it, who has not, days waiting, expiry; and what waits for your own signature |
| `list_templates` | Templates |
| `find_contacts` / `add_contact` | The contact book. `language` (nl, fr, en) sets the language of this person's mails and signing page |
| `create_draft_from_pdf` | Make a draft from a PDF with signers (each signer can have a `language`). The fields are placed (see below) unless `place_fields: false` |
| `place_signature_fields` | Place the fields in a draft that has none (or replace them with `replace: true`) |
| `create_draft_from_template` | Make a draft from a template, with one signer for each role |
| `download_document` | Save the original PDF, the signed PDF or the completion certificate |

## Signature fields (`fields.mjs`)

For each signer: a **signature**, and a **name** and the **signing date** (filled in when they sign, not editable).

1. **Labels.** "Signature", "Signed", "By:", "Handtekening", "Getekend", "Signé", "Signataire", "Unterschrift"
   (alone on their line, optionally with a blank line after) get a signature field on the line, or under the label
   when the line is too short. "Name/Naam/Nom" and "Date/Datum/Place and date/Lieu et date" labels near it get a
   name and a date field; a name that is already printed gets none. Each label block goes to the signer whose
   name, company or email domain is printed around it; the rest in the order of the signers list.
2. **No labels** (or more signers than labels): a block per signer (signature, name, date), two per row, under
   the text of the last page.
3. **Last page full**: a page titled "Signatures" is added at the end of the PDF, same size; the rest is unchanged.

The tool result says per signer where the fields went (`fields.signers[].where`), so Claude can tell the person
what to check. Body text that mentions a signature is not a label (the label must be short and stand alone).
Tests: `tests/fields-unit.mjs` (placement), and the browser round signs a draft with placed fields and checks that
the signature and the date land in them on the signed PDF.

## Remote: connect Claude

claude.ai: Settings → Connectors → Add custom connector → URL `https://sign.tappass.ai/mcp`, then Connect.
(On a Team or Enterprise plan an owner adds it under organization settings first.) Claude Code:

```bash
claude mcp add --transport http tappass-sign-remote https://sign.tappass.ai/mcp
```

Claude opens the TapPass Google sign-in (Cloudflare Access) and then a TapPass page "Connect to TapPass Sign".
Press Allow. Only tappass.ai and cogniqor.ai addresses with a TapPass Sign account get in.

Remote differences: `create_draft_from_pdf` takes the PDF as base64 (`pdf_base64`, `file_name`, at most 15 MB), and
there is no `download_document`; `get_document` gives the link where you download the PDF in the app.

How the login works (OAuth 2.1, as the MCP specification asks):
- Discovery: `/.well-known/oauth-protected-resource` and `/.well-known/oauth-authorization-server`.
- Clients register themselves (`/oauth/register`), but only with Claude's callback
  (`https://claude.ai/api/mcp/auth_callback`, the same on claude.com) or a localhost address (Claude Code).
- `/oauth/authorize` is behind Cloudflare Access. The server checks the Access token again (signature, issuer,
  audience, expiry, domain) and shows a consent page. Nothing is granted until you press Allow.
- Codes need PKCE (S256), work once and last 5 minutes. Access tokens last 1 hour. Refresh tokens are replaced at
  every use and stop 30 days after the login; then Claude asks you to connect again. Using an old refresh token
  again ends the whole login.
- The server stores only SHA-256 hashes of tokens, in `../mcp-remote-data/store.json` (mode 600).
- OpenSign sessions come from the SSO bridge (`installationId` `tappass-sign-mcp-remote`), over the private network
  `mcp-net` with a shared secret in `../.env.mcp`. The remote MCP has no master key. At every refresh the bridge
  checks again that the person still has an account.
- At most 120 tool calls a minute for each person; 20 registrations an hour and 60 token calls a minute for each address.
- The log of `opensign-mcp-remote` shows each login, each refusal and each tool call (person and tool name, no content).

Admin (inside the container, on a port that only the container itself can reach):

```bash
docker exec opensign-mcp-remote node remote-admin.mjs list                 # who is connected, until when
docker exec opensign-mcp-remote node remote-admin.mjs revoke someone@tappass.ai
docker exec opensign-mcp-remote node remote-admin.mjs revoke all            # everyone connects again
```

Removing a person's TapPass Sign account also ends their remote access within the hour (at the next refresh).
Tests: `tests/remote-round.mjs` (in `run-tests.sh`) checks the login rules and the tools through Cloudflare with a
short test token. `tests/oauth-flow.mjs` checks the full Google login; it needs a person to press Allow once.

## Local: setup

```bash
# 1. a 90-day session for one account, stored in ~/.config/tappass-sign-mcp/session (mode 600)
tappass/mcp/new-session.sh someone@tappass.ai
# 2. register it for Claude Code (after `npm ci` in tappass/mcp)
claude mcp add tappass-sign -s user -e OPENSIGN_API=http://127.0.0.1:3003/api/app -- \
  node "$PWD/tappass/mcp/server.mjs"
```

The MCP uses the local Caddy listener `127.0.0.1:3003`. This listener does not pass through Cloudflare Access or the
API guard's staff gate, because a local process has no Google cookie. It is reachable only from this machine.
The session runs out after 90 days. Then run `new-session.sh` again.
To revoke access, delete the `_Session` rows with installationId `tappass-sign-mcp`. Running `new-session.sh` also removes the old rows.
