#!/usr/bin/env node
// TapPass Sign MCP, local version (stdio, for Claude Code on this machine).
// The tools are in tools.mjs; the remote version for claude.ai is remote.mjs.
//
// Acts as one OpenSign user through a dedicated session token (no master key, no password).
// It can read and prepare. It cannot send, sign, or delete: sending stays one click in the app,
// after a person has checked the fields.
//
// Config (env):
//   OPENSIGN_API           default http://127.0.0.1:3002/api/app  (local Caddy, never leaves this machine)
//   OPENSIGN_APP_URL       default https://sign.tappass.ai        (only used to build links for people)
//   OPENSIGN_SESSION_FILE  default ~/.config/tappass-sign-mcp/session  (mode 600, one line: r:...)
//   OPENSIGN_APP_ID        default opensign

import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createSignServer } from "./tools.mjs";

const SESSION_FILE = process.env.OPENSIGN_SESSION_FILE || path.join(os.homedir(), ".config/tappass-sign-mcp/session");

let sessionToken = null;
async function getToken() {
  if (sessionToken) return sessionToken;
  const raw = (await fs.readFile(SESSION_FILE, "utf8")).trim();
  if (!/^r:[0-9a-f]{32}$/.test(raw)) throw new Error(`no valid session token in ${SESSION_FILE}`);
  sessionToken = raw;
  return raw;
}

const server = createSignServer({
  api: process.env.OPENSIGN_API || "http://127.0.0.1:3002/api/app",
  appUrl: process.env.OPENSIGN_APP_URL || "https://sign.tappass.ai",
  appId: process.env.OPENSIGN_APP_ID || "opensign",
  getToken,
  mode: "local",
});

await server.connect(new StdioServerTransport());
