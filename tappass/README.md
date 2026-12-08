# TapPass Sign

TapPass Sign is the TapPass edition of [OpenSign](https://github.com/OpenSignLabs/OpenSign), the open-source
document signing app. This repository is a fork of OpenSign. The branch `tappass` starts from an OpenSign release
tag (now `v3.3.1`). All TapPass work is in this `tappass/` folder. The OpenSign code outside it is not changed.

Production runs the official OpenSign images, pinned by digest, and changes them at start with the files below.
A new OpenSign release is a merge of the new tag into `tappass`. The patches fail closed, so the app does not start
if an upstream change breaks one. Check them against the new code, then run the tests.

## What is here

| Folder | What it does | Runs in |
|---|---|---|
| `hardening/` | Server patches (`patch-opensign.mjs`): master key only from inside, 6-digit signer codes that work once and expire after 15 minutes, one PDF (the completion certificate is part of the signed PDF, under one digital signature), and more. Web app patches (`patch-opensign-client.mjs`). Mails in TapPass style, in Dutch, French and English (`mail-skin.mjs`). Class permissions (`apply-permissions.mjs`). Dutch app texts (`locales/nl`). | the OpenSign server and web app containers |
| `brand/` | TapPass look of the web app: theme, logos, Geist font (OFL), CSS. The icon font: Font Awesome Free 6.7.2 in `vendor/` (the OpenSign build loads none; `vendor/fontawesome-tappass.css` says how it stands in for the Pro icons). The "Source code" link script. | served by Caddy at `/brand/` |
| `sso-bridge/` | Sign in with Google (through Cloudflare Access) into OpenSign. Gives sessions to the remote MCP over an internal network. | its own container |
| `api-guard/` | Allows only the API calls the app and signers need. Blocks the rest. | its own container |
| `mcp/` | MCP server for Claude: read documents, see who still has to sign, make drafts with the signature fields placed. It cannot send, sign or delete. See `mcp/README.md`. | local (stdio) and remote (`/mcp`, OAuth) |
| `filing/` | Files completed documents in Google Drive, one folder for each counterparty: the signed PDF, which ends with the completion certificate (older documents: the certificate as a second file). | a timer on the host |
| `tests/` | Unit checks and end-to-end rounds: signer API, a real browser, the remote MCP, Drive filing | by hand or `run-tests.sh` |

Not in this repository: deployment settings, secrets, certificates and operations notes. They are in a private
TapPass repository (`tappass-opensign-ops`), which mounts these folders into the containers.

## Tests

```bash
(cd tappass/mcp && npm ci) && (cd tappass/tests && npm ci)
node tappass/tests/fields-unit.mjs       # signature field placement
node tappass/tests/filing-unit.mjs       # Drive folder rules
# against a running TapPass Sign (local listeners 127.0.0.1:3002/3003, an MCP session, Docker access):
node tappass/tests/signer-round.mjs
node tappass/tests/browser-round.mjs     # needs Google Chrome
OWNER_EMAIL=someone@tappass.ai node tappass/tests/remote-round.mjs
FILING_DIR=/path/to/ops/filing node tappass/tests/filing-round.mjs   # real Drive, in a test folder that goes to the trash
```

The end-to-end rounds send no real mail. They use signers at `example.invalid` and remove everything they make.

## License

OpenSign is licensed under the GNU Affero General Public License v3 (see `LICENSE`). The files in this folder are
TapPass's changes to it and are licensed in the same way. The TapPass name and logos in `brand/` are TapPass
trademarks. The AGPL does not grant rights to them. Font Awesome Free in `brand/vendor/` has its own licenses (icons CC BY 4.0, fonts OFL 1.1, code MIT; see its `LICENSE.txt`).
