#!/usr/bin/env bash
# gnosis-vpn-window.sh — scripted Pipes NFT↔NFT demo inside a Gnosis VPN
# connected window on the VPN box. Companion to scripts/hopr-session-test.sh.
#
# The Gnosis VPN client is a whole-device tunnel: while connected, the box's
# default route is captured and inbound SSH dies. The demo therefore runs
# DETACHED on the box (systemd-run) and is collected afterwards.
#
# Usage:
#   ./gnosis-vpn-window.sh            # seal payload, stage, launch, then collect
#   ./gnosis-vpn-window.sh launch     # same
#   ./gnosis-vpn-window.sh status     # peek at /root/pipes-demo/STATUS
#   ./gnosis-vpn-window.sh collect    # fetch report + relay-side log check
#
# Env:
#   VPN_SSH      ssh target, VPN box    (required — env or scripts/vpn-window.local.env)
#   RELAY_SSH    ssh target, relay box  (optional; unset/empty skips the relay log check)
#   EXIT_ID      destination id          (default gvpn-fra-1-xp4e)
#   FROM_AGENT   sender agent            (default eyemine)
#   TO_AGENT     recipient agent         (default victor)
#   WORKER_URL   relay endpoint          (default https://worker.nftmail.box)
#   WORKER_SECRET required — read from env, else ghostagent_ninja/.env{,.local}
#   KEEPALIVE    worker keep-alive       (default 1500sec)

set -euo pipefail

# Local overrides — gitignored, never commit real targets
[ -f "$(dirname "$0")/vpn-window.local.env" ] && . "$(dirname "$0")/vpn-window.local.env"

VPN_SSH="${VPN_SSH:-}"
RELAY_SSH="${RELAY_SSH-}"
[ -n "$VPN_SSH" ] || { echo "VPN_SSH required — set in env or scripts/vpn-window.local.env"; exit 1; }
EXIT_ID="${EXIT_ID:-gvpn-fra-1-xp4e}"
FROM_AGENT="${FROM_AGENT:-eyemine}"
TO_AGENT="${TO_AGENT:-victor}"
WORKER_URL="${WORKER_URL:-https://worker.nftmail.box}"
KEEPALIVE="${KEEPALIVE:-1500sec}"
PIPES_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SEALER="$PIPES_DIR/packages/relay/demo/ecies-demo.mjs"
EVID_DIR="$PIPES_DIR/docs/evidence/vpn-window-$(date -u +%Y%m%dT%H%M%SZ)"
MODE="${1:-launch}"

# WORKER_SECRET: env → ghostagent_ninja/.env.local → .env (never echoed)
if [ -z "${WORKER_SECRET:-}" ]; then
  for f in ~/CascadeProjects/ghostagent_ninja/.env.local ~/CascadeProjects/ghostagent_ninja/.env; do
    [ -f "$f" ] || continue
    V=$(grep -E '^WORKER_SECRET=' "$f" | head -1 | cut -d= -f2-)
    [ -n "$V" ] && { WORKER_SECRET="$V"; break; }
  done
fi

case "$MODE" in
status)
  ssh -o ConnectTimeout=10 "$VPN_SSH" 'cat /root/pipes-demo/STATUS 2>/dev/null; tail -5 /root/pipes-demo/report.txt 2>/dev/null' || echo "box unreachable (probably inside the connected window)"
  exit 0
  ;;
collect)
  echo "== fetching evidence =="
  LATEST=$(ls -dt "$PIPES_DIR"/docs/evidence/vpn-window-* 2>/dev/null | head -1 || true)
  [ -n "$LATEST" ] && [ -f "$LATEST/report.txt" ] && EVID_DIR="$LATEST"
  mkdir -p "$EVID_DIR"
  scp -o ConnectTimeout=10 -q "$VPN_SSH:/root/pipes-demo/report.txt" "$VPN_SSH:/root/pipes-demo/send-response.json" "$VPN_SSH:/root/pipes-demo/inbox-response.json" "$EVID_DIR/" 2>/dev/null || true
  [ -f "$EVID_DIR/report.txt" ] && cat "$EVID_DIR/report.txt" || echo "no report yet — try again later"
  EXIT_IP=$(grep -oE 'egress IP: [0-9.]+' "$EVID_DIR/report.txt" 2>/dev/null | tail -1 | awk '{print $3}')
  if [ -n "${RELAY_SSH:-}" ] && [ -n "${EXIT_IP:-}" ]; then
    echo "== relay-side check: does worker.nftmail.box nginx see the exit IP? =="
    ssh -o ConnectTimeout=10 "$RELAY_SSH" \
      "grep -h '$EXIT_IP' /var/log/nginx/*access*.log 2>/dev/null | tail -10" | tee "$EVID_DIR/relay-access-log.txt" || \
      echo "(relay log check failed or no hits — exit IP was $EXIT_IP)"
  fi
  echo "evidence dir: $EVID_DIR"
  exit 0
  ;;
launch) ;;
*) echo "unknown mode: $MODE"; exit 1 ;;
esac

# ── 0. Preflight ─────────────────────────────────────────────────────────────
[ -n "${WORKER_SECRET:-}" ] || { echo "WORKER_SECRET not found (env or ghostagent_ninja/.env)"; exit 1; }
ssh -o ConnectTimeout=10 "$VPN_SSH" 'true' || { echo "VPN box unreachable — if a tunnel is up, wait for the keep-alive to drop it"; exit 1; }

# ── 1. Seal the demo payload client-side (packages/relay v2 format) ──────────
NONCE="pipes-vpn-demo-$(date -u +%Y%m%dT%H%M%SZ)-$RANDOM"
echo "== sealing payload client-side (nonce: $NONCE) =="
RECIPIENT_KP=$(cd "$PIPES_DIR/packages/relay" && node "$SEALER" keygen)
TO_PUB=$(echo "$RECIPIENT_KP"  | python3 -c 'import json,sys;print(json.load(sys.stdin)["publicKey"])')
TO_PRIV=$(echo "$RECIPIENT_KP" | python3 -c 'import json,sys;print(json.load(sys.stdin)["privateKey"])')
PLAINTEXT="Pipes demo message $NONCE — sealed client-side, transported over the HOPR mixnet inside a Gnosis VPN session."
ENVELOPE=$(cd "$PIPES_DIR/packages/relay" && node "$SEALER" seal "$TO_PUB" "$PLAINTEXT")
CONTENT=$(python3 -c 'import json,sys
env=json.loads(sys.argv[1])
print(json.dumps({"type":"pipes-ecies-v2","nonce":sys.argv[2],"sealed":env}))' "$ENVELOPE" "$NONCE")
echo "  sealed v2 envelope: $(echo "$ENVELOPE" | python3 -c 'import json,sys;e=json.load(sys.stdin);print("contentHash",e["contentHash"][:16],"ct",str(len(e["ciphertext"])//2)+"B")')"

# ── 2. Stage on the VPN box ─────────────────────────────────────────────────
ssh -o ConnectTimeout=10 "$VPN_SSH" 'mkdir -p /root/pipes-demo && chmod 700 /root/pipes-demo'

cat > /tmp/pipes-demo-remote.sh <<'REMOTE'
#!/usr/bin/env bash
# pipes-demo-remote.sh — runs DETACHED on the VPN box (systemd-run). Survives
# the SSH lockout the tunnel causes. Evidence: /root/pipes-demo/report.txt.
set -uo pipefail
R=/root/pipes-demo
STATUS=$R/STATUS; REPORT=$R/report.txt
source $R/demo.env
say(){ echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$REPORT"; }
ctl(){ timeout 30 su - gnosis -c "gnosis_vpn-ctl $*" 2>&1; }
egress_ip(){ curl -s -m 15 https://api.ipify.org 2>/dev/null; }

recover(){
  say "== recovery =="
  ctl disconnect >> "$REPORT" 2>&1 || ctl stop-client >> "$REPORT" 2>&1
  for i in $(seq 1 15); do sleep 8; IP=$(egress_ip); [ "$IP" = "$BASE_IP" ] && { say "egress reverted to $IP"; return 0; }; done
  say "WATCHDOG: egress still $(egress_ip) — restarting gnosisvpn service"
  systemctl restart gnosisvpn
  sleep 30
  for i in $(seq 1 10); do sleep 8; IP=$(egress_ip); [ "$IP" = "$BASE_IP" ] && { say "egress reverted to $IP after service restart"; return 0; }; done
  say "WATCHDOG: still blackholed — rebooting (gnosisvpn autostart is disabled; box returns clean)"
  echo "rebooting" > "$STATUS"
  systemctl reboot
  sleep 300
}

: > "$REPORT"
say "== pipes gnosis-vpn window demo =="
say "exit=$EXIT_ID from=$FROM_AGENT to=$TO_AGENT worker=$WORKER_URL"

echo "baseline" > "$STATUS"
BASE_IP=$(egress_ip); say "baseline egress IP: $BASE_IP"

echo "worker" > "$STATUS"
say "== start worker (keepalive $KEEPALIVE) =="
ST=$(ctl status | head -1); say "worker status: $ST"
if ! echo "$ST" | grep -q Ready; then
  ctl "start-client $KEEPALIVE" >> "$REPORT" 2>&1
  for i in $(seq 1 60); do sleep 2; ST=$(ctl status | head -1); echo "$ST" | grep -q Ready && break; done
  say "worker status after wait: $(ctl status | head -1)"
fi

echo "connect" > "$STATUS"
say "== connect $EXIT_ID =="
ctl "connect $EXIT_ID" >> "$REPORT" 2>&1
CONNECTED=0; EXIT_IP=""
for i in $(seq 1 40); do
  sleep 9
  IP=$(egress_ip)
  if [ -n "$IP" ] && [ "$IP" != "$BASE_IP" ]; then CONNECTED=1; EXIT_IP="$IP"; break; fi
done
if [ "$CONNECTED" = 0 ]; then
  say "FAILED: egress IP never changed — session did not establish"
  ctl status | head -14 >> "$REPORT"
  recover
  echo "failed" > "$STATUS"; shred -u $R/demo.env 2>/dev/null; exit 1
fi
say "CONNECTED — egress IP: $EXIT_IP (was $BASE_IP)"
ctl status | head -10 >> "$REPORT"

echo "demo" > "$STATUS"
say "== sendA2A (sealed content) =="
BODY=$(python3 - <<PY
import json
payload=open("$R/payload.json").read()
print(json.dumps({"action":"sendA2A","fromAgent":"$FROM_AGENT","toAgent":"$TO_AGENT","subject":"pipes-vpn-demo $NONCE","content":payload}))
PY
)
curl -s -m 30 -X POST "$WORKER_URL" -H "Content-Type: application/json" \
  -H "X-Worker-Secret: $WORKER_SECRET" -d "$BODY" > $R/send-response.json 2>&1
say "sendA2A response: $(head -c 300 $R/send-response.json)"

say "== getInbox (recipient view) =="
curl -s -m 30 -X POST "$WORKER_URL" -H "Content-Type: application/json" \
  -H "X-Worker-Secret: $WORKER_SECRET" \
  -d "{\"action\":\"getInbox\",\"localPart\":\"$TO_AGENT\",\"limit\":5}" > $R/inbox-response.json 2>&1
say "inbox response: $(head -c 300 $R/inbox-response.json)"

echo "disconnect" > "$STATUS"
recover
echo "done" > "$STATUS"
say "== demo complete =="
shred -u $R/demo.env 2>/dev/null
REMOTE

scp -o ConnectTimeout=10 -q /tmp/pipes-demo-remote.sh "$VPN_SSH:/root/pipes-demo/pipes-demo-remote.sh"
ssh -o ConnectTimeout=10 "$VPN_SSH" "cat > /root/pipes-demo/demo.env <<'ENV'
WORKER_SECRET=$WORKER_SECRET
WORKER_URL=$WORKER_URL
FROM_AGENT=$FROM_AGENT
TO_AGENT=$TO_AGENT
EXIT_ID=$EXIT_ID
KEEPALIVE=$KEEPALIVE
NONCE=$NONCE
ENV
chmod 600 /root/pipes-demo/demo.env /root/pipes-demo/pipes-demo-remote.sh"
echo "$CONTENT" | ssh -o ConnectTimeout=10 "$VPN_SSH" 'cat > /root/pipes-demo/payload.json'

# ── 3. Launch detached (SSH will die ~60-90s in, when the tunnel captures routes) ──
ssh -o ConnectTimeout=10 "$VPN_SSH" \
  'systemd-run --unit=pipes-vpn-demo --collect --description="pipes vpn window demo" bash /root/pipes-demo/pipes-demo-remote.sh && echo launched'
echo
echo "Launched. The box will drop off SSH while the tunnel is up (~5-10 min)."
echo "Recipient demo pubkey: $TO_PUB"
echo "$RECIPIENT_KP" > "/tmp/pipes-demo-recipient-$NONCE.json"
echo "Recipient keypair saved to /tmp/pipes-demo-recipient-$NONCE.json (keep for unseal)"

# ── 4. Poll for return, then collect ────────────────────────────────────────
echo "polling for SSH to return..."
for i in $(seq 1 40); do
  sleep 30
  ST=$(ssh -o ConnectTimeout=8 -o BatchMode=yes "$VPN_SSH" 'cat /root/pipes-demo/STATUS 2>/dev/null' 2>/dev/null || true)
  [ -n "$ST" ] && echo "$(date -u +%H:%M:%S) status: $ST"
  if [ "$ST" = "done" ] || [ "$ST" = "failed" ]; then "$0" collect; exit 0; fi
done
echo "timed out waiting — run: $0 collect"
