#!/usr/bin/env bash
# subnet (plan 3 DW-6.1, DW-6.2): lan1 is a subnet router for the LAN
# 10.0.1.0/24 behind its eth1, where host (10.0.1.5, not running
# lochness, no route back to the overlay: lan1 masquerades) listens on
# TCP 22 and 80. lan1's FORWARD policy is DROP (as on a Docker host), so
# only lochness's own FORWARD rules let the traffic through. lan2 runs
# with --accept-routes.
#   before approval        lan2 cannot reach host (ping)
#   after routes approve   lan2 reaches host (ping, TCP 22 and 80)
#   policy lan2 -> 10.0.1.0/24 TCP 80 only:
#                          lan2 -> host:80 ok, host:22 and lan1's own
#                          overlay address :80 dropped
#   routes revoke          lan2 cannot reach host:80 within the
#                          generation poll + 5 s
# iperf3 is the TCP client and server (as in acl.sh); only a connect that
# times out counts as a drop.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=6 # seconds: generation poll (1 s) + 5 s
ROUTE=10.0.1.0/24
HOST=10.0.1.5
topo_lan 2
_topo_check_name host
_topo_add_ns host
ip link add lns-r netns ln-lan1 type veth peer name eth0 netns ln-host
ip -n ln-lan1 link set lns-r name eth1
ip -n ln-lan1 addr add 10.0.1.1/24 dev eth1
ip -n ln-lan1 link set eth1 up
ip -n ln-host addr add "$HOST/24" dev eth0
ip -n ln-host link set eth0 up
ns_exec lan1 iptables -P FORWARD DROP || lab_fail "iptables -P FORWARD DROP on lan1"

lab_server
lab_nodes lan1 lan2
meshed() { status_has lan1 '^peer: +lan2 ' && status_has lan2 '^peer: +lan1 '; }
LAB_ON_TIMEOUT="lab_dump lan1 lan2" lab_wait 10 "lan1 and lan2 to list each other" meshed
UP_OUT=$(cli lan1 up --advertise-routes "$ROUTE" 2>&1) || lab_fail "lan1: up --advertise-routes: $UP_OUT"
UP_OUT=$(cli lan2 up --accept-routes 2>&1) || lab_fail "lan2: up --accept-routes: $UP_OUT"
# A refused route never reaches the daemon (usage error, exit 2).
if out=$(cli lan1 up --advertise-routes 0.0.0.0/0 2>&1); then
	lab_fail "lan1: up --advertise-routes 0.0.0.0/0 succeeded: $out"
fi
grep -q -- "--advertise-exit-node" <<<"$out" || lab_fail "the default-route refusal does not name --advertise-exit-node: $out"

srv() { ns_exec inet "$SRV" "$@" --state "$LAB_STATE/server"; }
node_id() { srv nodes list | awk -v n="$1" '$2 == n {print $1}'; }
ID1=$(node_id lan1)
ID2=$(node_id lan2)
[[ $ID1 =~ ^[0-9]+$ && $ID2 =~ ^[0-9]+$ ]] || lab_fail "no node IDs in nodes list: $ID1 $ID2"
advertised() { srv routes list | grep -Eq "^$ID1 +lan1 +${ROUTE//./\\.} +advertised, not approved"; }
LAB_ON_TIMEOUT="lab_dump lan1" lab_wait 10 "lan1's route in routes list" advertised

host_ping() { ns_exec lan2 ping -c 1 -W 1 "$HOST" >/dev/null 2>&1; }
no_host_ping() { ! host_ping; }
for _ in 1 2 3; do
	host_ping && lab_fail "lan2 reached $HOST before the route was approved"
done
lab_log "lan2 -> $HOST unreachable before approval"

for p in 22 80; do
	ns_bg host "iperf3-host-$p.log" iperf3 -s --forceflush -p "$p" -B "$HOST" >/dev/null
done
ns_bg lan1 iperf3-lan1-80.log iperf3 -s --forceflush -p 80 -B "${IP4[lan1]}" >/dev/null
for log in iperf3-host-22.log iperf3-host-80.log iperf3-lan1-80.log; do
	wait_for_log "$log" "Server listening on" 10
done

srv routes approve "$ID1" "$ROUTE" >/dev/null || lab_fail "lochness-server routes approve"
LAB_ON_TIMEOUT="lab_dump lan1 lan2" lab_wait "$LIMIT" "the approved route at lan2" status_has lan2 "^routes: +lan1 +${ROUTE//./\\.}"
LAB_ON_TIMEOUT="lab_dump lan1 lan2" lab_wait "$LIMIT" "lan2 -> $HOST through lan1" host_ping
lab_log "lan2 -> $HOST ok after approval"
# The routes are served (a failed forwarding setup would be a status
# warning, plan 3 row 101) and lan2's LAN is not inside them (row 100).
status_lacks lan1 '^warning:' || lab_fail "lan1 warns while serving: $(cli lan1 status)"
status_lacks lan2 '^warning:' || lab_fail "lan2 warns: $(cli lan2 status)"

# tcp_try <from> <addr> <port>: one 1 s iperf3 run; sets TCP_OUT.
tcp_try() { TCP_OUT=$(ns_exec "$1" iperf3 -c "$2" -p "$3" -t 1 --connect-timeout 2000 2>&1); }
tcp_dropped() {
	if tcp_try "$@"; then
		return 1
	fi
	if grep -qi 'busy' <<<"$TCP_OUT"; then
		lab_fail "TCP $1 -> $2:$3: the iperf3 server is busy: $TCP_OUT"
	fi
	grep -Eqi 'timed out|timeout' <<<"$TCP_OUT"
}
_dump() {
	echo "last iperf3 output: ${TCP_OUT:-}"
	ns_exec lan1 iptables -S FORWARD || true
	ns_exec lan1 iptables -t nat -S POSTROUTING || true
	lab_dump lan1 lan2
}
tcp_ok() {
	local LAB_ON_TIMEOUT=_dump
	lab_wait "$4" "TCP $1 -> $2:$3 to connect" tcp_try "$1" "$2" "$3"
	lab_log "TCP $1 -> $2:$3 ok"
}
tcp_drop() {
	local LAB_ON_TIMEOUT=_dump
	lab_wait "$4" "TCP $1 -> $2:$3 to be dropped (time out)" tcp_dropped "$1" "$2" "$3"
	lab_log "TCP $1 -> $2:$3 dropped"
}
tcp_ok lan2 "$HOST" 22 10
tcp_ok lan2 "$HOST" 80 10
tcp_ok lan2 "${IP4[lan1]}" 80 10

cat >"$LAB_STATE/policy.json" <<EOF
{"rules": [{"src": ["node:$ID2"], "dst": ["$ROUTE"], "ports": ["80"], "proto": ["tcp"], "comment": "lan2 may reach the LAN web server"}]}
EOF
srv policy set "$LAB_STATE/policy.json" >/dev/null || lab_fail "lochness-server policy set"
lab_log "policy set: node:$ID2 -> $ROUTE TCP 80 only"
# ICMP is not allowed under the policy: the host ping stopping shows it
# reached lan1's filter.
LAB_ON_TIMEOUT=_dump lab_wait "$LIMIT" "the policy on lan1 (lan2's ping to $HOST unanswered)" no_host_ping
tcp_ok lan2 "$HOST" 80 5
tcp_drop lan2 "$HOST" 22 5
tcp_drop lan2 "${IP4[lan1]}" 80 5
meshed || lab_fail "the policy took a peer out of a netmap: $(cli lan1 status; cli lan2 status)"

srv routes revoke "$ID1" "$ROUTE" >/dev/null || lab_fail "lochness-server routes revoke"
revoked_at=$(date +%s)
# Without the route lan2 has no path to the LAN at all (no default
# route), so any failed connect counts here, not only a time out.
not_reached() { ! tcp_try "$@"; }
LAB_ON_TIMEOUT=_dump lab_wait "$LIMIT" "lan2 -> $HOST:80 to stop after the revocation" not_reached lan2 "$HOST" 80
lab_log "the revoked route was unreachable $(($(date +%s) - revoked_at)) s after routes revoke (limit $LIMIT s)"
status_lacks lan2 "^routes: +lan1 " || lab_fail "lan2 still lists lan1's route: $(cli lan2 status)"
lab_log "subnet: PASS"
