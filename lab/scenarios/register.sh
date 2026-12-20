#!/usr/bin/env bash
# register (DW-7.2): lochness-server in the internet namespace; three LAN
# nodes start lochnessd on a real TUN one after another and join with
# `lochness up` and one reusable pre-auth key, read from stdin (lan1) or an
# owner-only --authkey-file (the others); first contact pins the
# server key. Within 5 s of the last join (pushed on the map stream; plan 2
# removed plan 1's map poll), `lochness status` on each lists 2 peers, and
# all pairs ping over the overlay.
# Then lan1's daemon is restarted: it comes back on its own with the same
# address and no auth key, and the mesh pings again.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

N=3
LIMIT=5 # seconds from the last join to a complete mesh
NODES=()
for n in $(seq 1 "$N"); do NODES+=("lan$n"); done
topo_lan "$N"

# The server. Only the auth key's shape is ever printed, never the key.
lab_server_init
[[ $AUTH =~ ^lnauth- ]] || lab_fail "unexpected pre-auth key: ${#AUTH} characters, without the lnauth- prefix"
lab_server_start server.log >/dev/null

# The key never goes on a command line: lan1 reads it from stdin, the
# others from the owner-only file lab_server_init wrote.
for n in "${NODES[@]}"; do
	if [ "$n" = lan1 ]; then
		lab_join "$n" - <"$LAB_STATE/authkey"
	else
		lab_join "$n"
	fi
	case $UP_OUT in *warning*) lab_fail "$n: unexpected warning: $UP_OUT" ;; esac
	grep -q "^lochness: up: Running as $n " <<<"$UP_OUT" || lab_fail "$n: unexpected up output: $UP_OUT"
done
joined=$(date +%s)

# The lab has no lochness group, so the local API socket falls back to 0600
# and root's, with a startup warning.
grep -q 'warning: socket group "lochness"' "$LAB_LOGS/lochnessd-lan1.log" || lab_fail "no socket-group warning in lan1's log"
[ "$(stat -c '%a %u' "$(sock lan1)")" = "600 0" ] || lab_fail "socket mode/owner: $(stat -c '%a %u' "$(sock lan1)")"
# First contact pinned the server's key.
status_has lan1 "^server: .*$SKEY" || lab_fail "lan1 did not pin $SKEY: $(cli lan1 status)"

# wait_peers <seconds>: every node's status lists N-1 peers, each with an
# endpoint. A joining node is pushed to its peers twice: when it registers
# (no endpoint yet) and, a batch tick later, when its first map request
# reports its endpoints.
wait_peers() {
	local LAB_ON_TIMEOUT="lab_dump ${NODES[*]}"
	lab_wait "$1" "every node to list $((N - 1)) peers with endpoints" peers_with_endpoints
}
peers_with_endpoints() {
	local n st
	for n in "${NODES[@]}"; do
		st=$(cli "$n" status) || return 1
		[ "$(awk '/^peer:/ && $NF != "-"' <<<"$st" | wc -l | tr -d ' ')" = $((N - 1)) ] || return 1
	done
}
wait_peers "$LIMIT"
# Each advertised endpoint is the peer's LAN address (not loopback, not its
# overlay or TUN address), so the stock bind dials the right one.
for n in "${NODES[@]}"; do
	bad=$(cli "$n" status | awk '/^peer:/ && $NF !~ /^203\.0\.113\.1[0-9][0-9]:[0-9]+$/')
	[ -z "$bad" ] || lab_fail "$n: peer endpoint not a LAN address: $bad"
done
lab_log "every node lists $((N - 1)) peers $(($(date +%s) - joined)) s after the last join (limit $LIMIT s)"

declare -A IP6
for n in "${NODES[@]}"; do
	IP4[$n]=$(cli "$n" ip -4)
	IP6[$n]=$(cli "$n" ip -6)
	ns_exec "$n" ip -4 addr show dev "$TUN" | grep -q "inet ${IP4[$n]}/32" || lab_fail "$n: $TUN lacks ${IP4[$n]}"
done

# ping_all: every pair over IPv4 and IPv6. The first packet waits for the
# WireGuard handshake, and an initiation a peer dropped is retried only
# after 5 s, so each ping gets 8 tries.
ping_all() {
	local n m
	for n in "${NODES[@]}"; do
		for m in "${NODES[@]}"; do
			[ "$m" = "$n" ] && continue
			ping_peer "$n" "$m" 8
			ping_peer "$n" "$m" 8 "${IP6[$m]}"
		done
	done
}
ping_all
elapsed=$(($(date +%s) - joined))
[ "$elapsed" -le "$LIMIT" ] || lab_fail "all pairs pinged $elapsed s after the last join, want within $LIMIT s"
lab_log "all pairs ping $elapsed s after the last join (limit $LIMIT s)"

# The auth key is in no log (it travels only in the up request).
if grep -rqF "$AUTH" "$LAB_LOGS"; then
	lab_fail "the pre-auth key appears in a log: $(grep -rlF "$AUTH" "$LAB_LOGS")"
fi

# Restart lan1's daemon: it comes up again by itself (stored server, pin
# and address; no auth key) and the mesh heals with the push of its new
# endpoint.
lab_stop "${PID[lan1]}" "lan1's lochnessd"
PID[lan1]=$(lab_daemon lan1 lochnessd-lan1-restart.log)
wait_for_log lochnessd-lan1-restart.log "bringing the node up again on $URL" 10
LAB_ON_TIMEOUT="lab_dump lan1" lab_wait 10 "lan1 to be Running after the restart" status_has lan1 '^state: *Running'
# (on timeout, lab_wait dumps lan1 and calls lab_fail)
[ "$(cli lan1 ip -4)" = "${IP4[lan1]}" ] || lab_fail "lan1: address changed across the restart: $(cli lan1 ip -4) != ${IP4[lan1]}"
lab_log "lan1: restarted with the same address ${IP4[lan1]}, no auth key"
wait_peers "$LIMIT"
ping_all
