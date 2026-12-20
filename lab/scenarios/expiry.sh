#!/usr/bin/env bash
# expiry (plan 3 DW-1.1): two LAN nodes join; an admin expires lan2's node
# key through the admin API (unix socket, an API key from `apikey
# create`). Within 5 s lan1's status lists no peer and lan2 shows the
# "node key expired" warning. `lochness up --force-reauth` with the
# pre-auth key brings lan2 back with the same overlay address and a new
# node key, and the pair pings again. The API key and the pre-auth key
# appear in no log.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=5 # seconds from the expiry to lan1 dropping lan2
topo_lan 2
lab_server
lab_nodes lan1 lan2
joined=$(date +%s)
# Each node must list the other before the first ping: lan1 learns of
# lan2 from a pushed netmap after lan2's `up` returns, and a ping with no
# overlay route fails at once (no default route on the LAN), so the
# ping_peer tries alone are no wait (as direct-lan and stream wait first).
meshed() { status_has lan1 '^peer: +lan2 ' && status_has lan2 '^peer: +lan1 '; }
LAB_ON_TIMEOUT="lab_dump lan1 lan2" lab_wait 10 "lan1 and lan2 to list each other" meshed
lab_log "lan1 and lan2 list each other ($(($(date +%s) - joined)) s after the last join)"
ping_peer lan1 lan2 8
ping_peer lan2 lan1 8

# An admin API key in an owner-only file; never printed.
(umask 077 && ns_exec inet "$SRV" apikey create --state "$LAB_STATE/server" >"$LAB_STATE/apikey") ||
	lab_fail "lochness-server apikey create"
grep -q '^lnapi-' "$LAB_STATE/apikey" || lab_fail "unexpected API key shape"
ADMIN=(--admin-url "unix:$LAB_STATE/server/admin.sock" --api-key-file "$LAB_STATE/apikey")
srv_admin() { ns_exec inet "$SRV" "$@" "${ADMIN[@]}"; }

# node_field <name> <column>: a column of `nodes list` for the node.
node_field() { srv_admin nodes list | awk -v n="$1" -v c="$2" '$2 == n {print $c}'; }
ID=$(node_field lan2 1)
OLDKEY=$(node_field lan2 4)
[[ $ID =~ ^[0-9]+$ ]] || lab_fail "no node ID for lan2 in nodes list: $(srv_admin nodes list)"
lab_log "lan2 is node $ID with key $OLDKEY"

expired=$(date +%s)
srv_admin nodes expire "$ID" >/dev/null || lab_fail "nodes expire $ID"
no_peers() { status_lacks lan1 '^peer:'; }
LAB_ON_TIMEOUT="lab_dump lan1" lab_wait "$LIMIT" "lan1 to drop the expired lan2" no_peers
lab_log "lan1 dropped lan2 $(($(date +%s) - expired)) s after the expiry (limit $LIMIT s)"
LAB_ON_TIMEOUT="lab_dump lan2" lab_wait 10 "lan2's key expired warning" \
	status_has lan2 '^warning:.*node key expired'
listing=$(srv_admin nodes list)
grep -q '(expired)' <<<"$listing" || lab_fail "nodes list does not mark lan2 expired"

# No --hostname: re-auth keeps the name lan2 joined under (lab_join's
# --hostname), not the container's own host name (plan 3 row 20 ruling).
UP_OUT=$(cli lan2 up --force-reauth --authkey-file "$LAB_STATE/authkey" 2>&1) || {
	lab_dump lan2
	lab_fail "lan2: lochness up --force-reauth failed: $UP_OUT"
}
lab_log "lan2: $UP_OUT"
[ "$(cli lan2 ip -4)" = "${IP4[lan2]}" ] || lab_fail "lan2: address changed: $(cli lan2 ip -4) != ${IP4[lan2]}"
NEWKEY=$(node_field lan2 4)
[ -n "$NEWKEY" ] && [ "$NEWKEY" != "$OLDKEY" ] || lab_fail "lan2's node key did not change: $NEWKEY"
[ "$(node_field lan2 1)" = "$ID" ] || lab_fail "lan2's node ID changed or it was renamed: $(srv_admin nodes list)"
[ ! -e "$LAB_STATE/lan2-state/node.next" ] || lab_fail "lan2 left a staged node key"
LAB_ON_TIMEOUT="lab_dump lan1" lab_wait 10 "lan1 to list lan2 again" status_has lan1 '^peer: +lan2 '
ping_peer lan1 lan2 8
ping_peer lan2 lan1 8
lab_log "lan2 rejoined as node $ID with ${IP4[lan2]} and key $NEWKEY"

for secret in "$AUTH" "$(cat "$LAB_STATE/apikey")"; do
	if grep -rqF "$secret" "$LAB_LOGS"; then
		lab_fail "a key appears in a log: $(grep -rlF "$secret" "$LAB_LOGS")"
	fi
done
