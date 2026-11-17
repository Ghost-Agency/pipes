#!/usr/bin/env bash
# hopr-session-test.sh — create a HOPR mixnet session on a remote hoprd and push an
# HTTP request through it. Repeatable Pipes transport test harness.
#
# Usage:
#   HOPR_SSH=root@135.181.252.73 ./hopr-session-test.sh <destination_addr> [target_json]
#
#   destination_addr   exit node's on-chain address (0x...)
#   target_json        session target, e.g. '{"Service":0}' or '{"Plain":"1.2.3.4:80"}'
#                      (default: {"Service":0})
#
# Requires on the node host: docker container `hoprd`, /root/compose/.env-secrets with
# HOPRD_API_TOKEN, curl, python3, nsenter (util-linux).
#
# The session listener binds INSIDE the hoprd container's network namespace; this
# script reaches it via nsenter. See docs/HOPR_TRANSPORT_TEST_2026-11.md.

set -euo pipefail

SSH_HOST="${HOPR_SSH:-root@135.181.252.73}"
DEST="${1:?usage: $0 <destination_addr> [target_json]}"
TARGET="${2:-{\"Service\":0}}"
HOPS="${HOPS:-1}"

ssh -o ConnectTimeout=10 "$SSH_HOST" bash -s -- "$DEST" "$TARGET" "$HOPS" <<'REMOTE'
set -euo pipefail
DEST="$1"; TARGET="$2"; HOPS="$3"
T=$(grep HOPRD_API_TOKEN /root/compose/.env-secrets | cut -d= -f2-)
API=http://127.0.0.1:3001

echo "== node info =="
curl -s -m 8 -H "X-Auth-Token: $T" "$API/api/v4/node/info" | python3 -c \
  'import json,sys;d=json.load(sys.stdin);print(d["connectivityStatus"],d["hoprNetworkName"])'

echo "== create session =="
S=$(curl -s -m 30 -X POST -H "X-Auth-Token: $T" -H "Content-Type: application/json" \
  "$API/api/v4/session/tcp" \
  -d "{\"destination\":\"$DEST\",\"forwardPath\":{\"Hops\":$HOPS},\"returnPath\":{\"Hops\":$HOPS},\"target\":$TARGET}")
echo "$S" | python3 -m json.tool | head -8
HOST=$(echo "$S" | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d["ip"])')
PORT=$(echo "$S" | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d["port"])')
echo "listener: $HOST:$PORT"

echo "== request through mixnet =="
PID=$(docker inspect hoprd -f '{{.State.Pid}}')
nsenter -t "$PID" -n bash -c "time curl -s -m 60 http://$HOST:$PORT/" || true

echo "== session log (last 2m) =="
docker logs hoprd --since 2m 2>&1 | grep -iE "session" | grep -v surb_telemetry | tail -10
REMOTE
