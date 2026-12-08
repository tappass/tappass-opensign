#!/bin/sh
# Make (or replace) the TapPass Sign MCP's login token: a Parse session for one OpenSign user,
# valid 90 days, stored in ~/.config/tappass-sign-mcp/session (mode 600). No password involved:
# the session is created with the master key from inside the server container.
# Usage: tappass/mcp/new-session.sh <email>
set -eu
EMAIL="${1:?usage: new-session.sh <email of the TapPass Sign account>}"
DIR="$HOME/.config/tappass-sign-mcp"; mkdir -p "$DIR"; chmod 700 "$DIR"
TOKEN=$(docker exec -e EMAIL="$EMAIL" OpenSignServer-container node -e '
const H={"X-Parse-Application-Id":"opensign","X-Parse-Master-Key":process.env.MASTER_KEY,"Content-Type":"application/json"};
const B="http://localhost:8080/app";
(async()=>{
  const u=(await (await fetch(B+"/classes/_User?where="+encodeURIComponent(JSON.stringify({email:process.env.EMAIL}))+"&limit=2",{headers:H})).json()).results||[];
  if(u.length!==1) throw new Error("user not found: "+process.env.EMAIL);
  const ptr={__type:"Pointer",className:"_User",objectId:u[0].objectId};
  const old=(await (await fetch(B+"/classes/_Session?where="+encodeURIComponent(JSON.stringify({user:ptr,installationId:"tappass-sign-mcp"})),{headers:H})).json()).results||[];
  for(const s of old) await fetch(B+"/classes/_Session/"+s.objectId,{method:"DELETE",headers:H});
  const tok="r:"+require("crypto").randomBytes(16).toString("hex");
  const r=await fetch(B+"/classes/_Session",{method:"POST",headers:H,body:JSON.stringify({user:ptr,sessionToken:tok,
    expiresAt:{__type:"Date",iso:new Date(Date.now()+90*864e5).toISOString()},
    createdWith:{action:"login",authProvider:"tappass-sign-mcp"},restricted:false,installationId:"tappass-sign-mcp"})});
  if(!r.ok) throw new Error(await r.text());
  process.stdout.write(tok);
})().catch(e=>{console.error(e.message);process.exit(1)});')
umask 077; printf '%s\n' "$TOKEN" > "$DIR/session"; chmod 600 "$DIR/session"
echo "MCP session for $EMAIL written to $DIR/session (valid 90 days; old MCP sessions removed)"
