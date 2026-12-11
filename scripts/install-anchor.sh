#!/bin/bash
# Install the rustwall anchor point and prove that enforcement actually works.
#
#   sudo ./scripts/install-anchor.sh              install + verify
#   sudo ./scripts/install-anchor.sh --verify-only    re-run the proof only
#   sudo ./scripts/install-anchor.sh --uninstall      restore the backup
#
# What it changes: appends one line, `anchor "rustwall"`, to /etc/pf.conf and
# reloads it. Without that reference, `pfctl -a rustwall -f -` stores rules in an
# anchor that the kernel never evaluates. The previous file is copied to
# /etc/pf.conf.rustwall-backup-<timestamp>, and the backup is restored
# automatically if the proof fails.
#
# The proof is a real packet test on loopback: connect (baseline), load a deny
# rule into the anchor, connect again (must fail), flush, connect again (must
# succeed). /etc/pf.conf has no `set skip on lo0`, so loopback is filtered.

set -euo pipefail

ANCHOR="rustwall"
CONF="/etc/pf.conf"
MODE="${1:-install}"
BACKUP=""
ENABLED_PF=0
LISTENER_PID=""
SAVED_RULES=""

log() { printf '%s\n' "$*"; }

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run with sudo (pfctl needs root)" >&2
    exit 1
fi

if [ ! -f "$CONF" ]; then
    echo "error: $CONF not found" >&2
    exit 1
fi

cleanup() {
    if [ -n "$LISTENER_PID" ]; then kill "$LISTENER_PID" 2>/dev/null || true; fi
    if [ -n "$SAVED_RULES" ]; then rm -f "$SAVED_RULES" || true; fi
}
trap cleanup EXIT

restore_conf() {
    if [ -n "$BACKUP" ] && [ -f "$BACKUP" ]; then
        cp -p "$BACKUP" "$CONF"
        pfctl -f "$CONF" >/dev/null 2>&1 || true
        log "restored $CONF from $BACKUP"
    fi
}

rollback() {
    pfctl -a "$ANCHOR" -F rules >/dev/null 2>&1 || true
    if [ -n "$SAVED_RULES" ] && [ -s "$SAVED_RULES" ]; then
        pfctl -a "$ANCHOR" -f "$SAVED_RULES" >/dev/null 2>&1 || true
    fi
    restore_conf
    if [ "$ENABLED_PF" -eq 1 ]; then pfctl -d >/dev/null 2>&1 || true; fi
    exit 1
}

case "$MODE" in
    install | --verify-only) ;;
    --uninstall)
        LATEST="$(ls -1t /etc/pf.conf.rustwall-backup-* 2>/dev/null | head -1 || true)"
        if [ -z "$LATEST" ]; then
            echo "no rustwall backup found; remove the anchor line from $CONF manually" >&2
            exit 1
        fi
        cp -p "$LATEST" "$CONF"
        pfctl -a "$ANCHOR" -F rules >/dev/null 2>&1 || true
        if pfctl -f "$CONF"; then
            log "restored $CONF from $LATEST and flushed anchor '$ANCHOR'"
            exit 0
        fi
        echo "error: pfctl could not reload $CONF" >&2
        exit 1
        ;;
    *)
        echo "usage: $0 [--verify-only | --uninstall]" >&2
        exit 2
        ;;
esac

if [ "$MODE" = "install" ]; then
    if grep -qE "^[[:space:]]*anchor[[:space:]]+\"$ANCHOR\"" "$CONF"; then
        log "anchor point already present in $CONF"
    else
        BACKUP="$CONF.rustwall-backup-$(date +%Y%m%d%H%M%S)"
        cp -p "$CONF" "$BACKUP"
        {
            printf '\n# rustwall: anchor point for the rustwall rule engine\n'
            printf 'anchor "%s"\n' "$ANCHOR"
        } >>"$CONF"
        log "appended 'anchor \"$ANCHOR\"' to $CONF"
        log "backup: $BACKUP"
    fi

    if ! pfctl -s info 2>/dev/null | grep -q 'Status: Enabled'; then
        pfctl -e >/dev/null 2>&1 || true
        ENABLED_PF=1
        log "pf was disabled; enabled it"
    fi

    if ! pfctl -f "$CONF" >/dev/null; then
        echo "error: pfctl -f $CONF failed" >&2
        rollback
    fi
fi

if ! pfctl -sr 2>/dev/null | grep -qF "anchor \"$ANCHOR\""; then
    echo "error: anchor point '$ANCHOR' is not active; run without --verify-only" >&2
    exit 1
fi
log "anchor point '$ANCHOR' is active"

# --- real packet proof ------------------------------------------------------
PORT=45999
while lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; do
    PORT=$((PORT + 1))
done

python3 - "$PORT" <<'PY' &
import socket
import sys

port = int(sys.argv[1])
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", port))
server.listen(8)
server.settimeout(30)
try:
    while True:
        connection, _ = server.accept()
        connection.close()
except Exception:
    pass
PY
LISTENER_PID=$!
sleep 0.6

probe() {
    python3 - "$1" <<'PY'
import socket
import sys

port = int(sys.argv[1])
sock = socket.socket()
sock.settimeout(2.0)
try:
    sock.connect(("127.0.0.1", port))
except Exception as exc:
    print(f"  blocked: {exc}")
    sys.exit(1)
print("  connected")
sys.exit(0)
PY
}

log "1/3 baseline: connecting to 127.0.0.1:$PORT"
if ! probe "$PORT"; then
    echo "error: baseline connection failed (listener did not come up)" >&2
    rollback
fi

SAVED_RULES="$(mktemp)"
pfctl -a "$ANCHOR" -sr >"$SAVED_RULES" 2>/dev/null || true

RULE_FILE="$(mktemp)"
printf 'block drop out quick proto tcp from any to 127.0.0.1 port %s\n' "$PORT" >"$RULE_FILE"
if ! pfctl -a "$ANCHOR" -f "$RULE_FILE" 2>/dev/null; then
    rm -f "$RULE_FILE"
    echo "error: could not load the test rule into anchor '$ANCHOR'" >&2
    rollback
fi
rm -f "$RULE_FILE"

log "2/3 expecting the same connection to be blocked"
if probe "$PORT"; then
    echo "error: traffic was NOT blocked — the anchor is loaded but not evaluated" >&2
    rollback
fi

pfctl -a "$ANCHOR" -F rules >/dev/null 2>&1 || true
if [ -s "$SAVED_RULES" ]; then
    pfctl -a "$ANCHOR" -f "$SAVED_RULES" >/dev/null 2>&1 || true
fi

log "3/3 expecting the connection to succeed again"
if ! probe "$PORT"; then
    echo "error: still blocked after flushing the anchor" >&2
    rollback
fi

log ""
log "VERIFIED: rules loaded into anchor '$ANCHOR' are enforced by pf."
log "remove everything with: sudo $0 --uninstall"
