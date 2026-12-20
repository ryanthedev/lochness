#!/usr/bin/env bash
# stream (plan 2 DW-1.7): the netmap stream on real TUN devices.
#   join     three LAN nodes mesh; a fourth joins and every pair pings
#            within 5 s of its join, nobody restarted
#   leave    `lochness-server nodes delete` (its own process) drops the
#            fourth node from every peer within 5 s and closes its stream:
#            its daemon is refused on reconnect and asks for an auth key
#   restart  lochness-server is stopped and started again: pings between
#            the remaining nodes keep working while it is down, the nodes
#            resync with the new server process, and a node that joins
#            after the restart reaches every peer within 5 s
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

N=5 # lan1-3 from the start, lan4 joins and is deleted, lan5 joins after the restart
LIMIT=5
topo_lan "$N"
lab_server_init
SPID=$(lab_server_start server.log)

# wait_mesh <seconds> <node>...: each listed node shows Running with exactly
# the other listed nodes as peers.
wait_mesh() {
	local limit=$1 LAB_ON_TIMEOUT
	shift
	LAB_ON_TIMEOUT="lab_dump $*"
	lab_wait "$limit" "nodes $* to list $(($# - 1)) peers each" meshed "$@"
}
meshed() {
	local n st
	for n in "$@"; do
		st=$(cli "$n" status 2>/dev/null) || return 1
		grep -q '^state:.*Running' <<<"$st" && [ "$(grep -c '^peer:' <<<"$st")" = $(($# - 1)) ] || return 1
	done
}

ping_all() { # <node>...
	local n m
	for n in "$@"; do
		for m in "$@"; do
			[ "$m" = "$n" ] || ping_peer "$n" "$m" 8
		done
	done
}
within() { # <start> <what>: fail unless now is within LIMIT s of start
	local took=$(($(date +%s) - $1))
	[ "$took" -le "$LIMIT" ] || lab_fail "$2 took $took s, want within $LIMIT s"
	lab_log "$2 within $took s (limit $LIMIT s)"
}

# join
lab_nodes lan1 lan2 lan3
wait_mesh "$LIMIT" lan1 lan2 lan3
ping_all lan1 lan2 lan3
t=$(date +%s)
lab_nodes lan4
wait_mesh "$LIMIT" lan1 lan2 lan3 lan4
ping_all lan1 lan2 lan3 lan4
within "$t" "lan4's join reaching every pair"

# leave
ID4=$(ns_exec inet "$SRV" nodes list --state "$LAB_STATE/server" | awk '$2 == "lan4" { print $1 }')
[ -n "$ID4" ] || lab_fail "lan4 not in nodes list"
t=$(date +%s)
ns_exec inet "$SRV" nodes delete --state "$LAB_STATE/server" "$ID4" >/dev/null || lab_fail "nodes delete $ID4"
for n in lan1 lan2 lan3; do
	LAB_ON_TIMEOUT="lab_dump $n" lab_wait "$LIMIT" "$n to drop lan4 after the CLI delete" \
		status_lacks "$n" '^peer:[[:space:]]*lan4[[:space:]]'
done
within "$t" "the CLI delete of lan4 reaching every peer"
LAB_ON_TIMEOUT="lab_dump lan4" lab_wait "$LIMIT" "lan4 to ask for an auth key" status_has lan4 '^state:.*NeedsAuthKey'
grep -q "stream" "$LAB_LOGS/lochnessd-lan4.log" || lab_fail "lan4's log does not show its stream ending: $(cat "$LAB_LOGS/lochnessd-lan4.log")"
within "$t" "lan4's stream closing and its reconnect being refused"

# restart
lab_stop "$SPID" lochness-server
lab_log "lochness-server stopped"
# Every node notices its stream ended (Status.LastError) ...
for n in lan1 lan2 lan3; do
	LAB_ON_TIMEOUT="lab_dump $n" lab_wait 10 "$n to notice the server stop" status_has "$n" '^last error:'
done
ping_all lan1 lan2 lan3 # ... while WireGuard keeps its peers
lab_log "pings between lan1-3 work while the server is down"
SPID=$(lab_server_start server-restart.log)
# A stream that delivered a netmap clears LastError: each node resynced
# with the new server process (backoff: at most 1 min plus jitter).
for n in lan1 lan2 lan3; do
	LAB_ON_TIMEOUT="lab_dump $n" lab_wait 80 "$n to resync with the restarted server" status_lacks "$n" '^last error:'
done
lab_log "lan1-3 resynced with the restarted server"
wait_mesh "$LIMIT" lan1 lan2 lan3
ping_all lan1 lan2 lan3
t=$(date +%s)
lab_nodes lan5
wait_mesh "$LIMIT" lan1 lan2 lan3 lan5
ping_all lan1 lan2 lan3 lan5
within "$t" "lan5's join after the server restart reaching every pair"
lab_log "stream ok"
