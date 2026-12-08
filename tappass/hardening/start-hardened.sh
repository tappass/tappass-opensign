#!/bin/sh
# Start wrapper for the OpenSign server (TapPass).
#  1. hardening/patch-opensign.mjs: security patches; if one does not match the image, do not start.
#  2. hardening/apply-permissions.mjs: re-apply data permissions once the server is up
#     (OpenSign migrations may reset them after an update).
#  3. hardening/mail-skin.mjs: every outgoing mail in the TapPass layout and voice (preloaded into the server).
set -eu
node /hardening/patch-opensign.mjs
( sleep 25; node /hardening/apply-permissions.mjs || echo "tappass: apply-permissions FAILED" >&2 ) &
export NODE_OPTIONS="${NODE_OPTIONS:-} --import /hardening/mail-skin.mjs"
exec npm start
