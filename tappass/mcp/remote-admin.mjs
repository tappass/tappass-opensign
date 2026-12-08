// Admin for the remote MCP. Runs inside the container and talks to its loopback-only admin port.
//   docker exec opensign-mcp-remote node remote-admin.mjs list
//   docker exec opensign-mcp-remote node remote-admin.mjs revoke <email|all|tests>   (tests: only test tokens)
//   docker exec opensign-mcp-remote node remote-admin.mjs test-token <email> [minutes]   (prints the token; for tests)
const [cmd, arg, arg2] = process.argv.slice(2);
const call = async (p, body) => {
  const r = await fetch(`http://127.0.0.1:8094${p}`, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {});
  const j = await r.json();
  if (!r.ok) { console.error(j.error || r.status); process.exit(1); }
  return j;
};
if (cmd === "list") console.log(JSON.stringify(await call("/list"), null, 2));
else if (cmd === "revoke" && arg) console.log(JSON.stringify(await call("/revoke", { email: arg })));
else if (cmd === "test-token" && arg) process.stdout.write((await call("/test-token", { email: arg, minutes: Number(arg2) || 10 })).access_token);
else { console.error("usage: remote-admin.mjs list | revoke <email|all|tests> | test-token <email> [minutes]"); process.exit(2); }
