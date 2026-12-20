#!/usr/bin/env bash
# acl (plan 3 DW-4.1): two LAN nodes on real TUNs join; before any policy
# every listener is reachable (so each negative below is a drop, not a
# missing server). Then `lochness-server policy set` (local, another
# process) allows lan1 -> lan2 TCP 22 only, and the node filters enforce
# it within the generation poll plus 5 s:
#   lan1 -> lan2:22   connects and carries data both ways (replies flow)
#   lan1 -> lan2:80   times out (dropped by lan2's filter, not refused)
#   lan2 -> lan1:22   times out (lan2 may not initiate to lan1)
#   lan1 <-> lan2 pings fail (ICMP is not allowed; also how the scenario
#   sees the policy reach each node's filter before the TCP checks)
# iperf3 is the TCP client and server: it is in the lab image, and only
# a connect that times out counts as a drop (tcp_dropped).
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=6 # seconds: generation poll (1 s) + 5 s
topo_lan 2
lab_server
lab_nodes lan1 lan2
meshed() { status_has lan1 '^peer: +lan2 ' && status_has lan2 '^peer: +lan1 '; }
LAB_ON_TIMEOUT="lab_dump lan1 lan2" lab_wait 10 "lan1 and lan2 to list each other" meshed
ping_peer lan1 lan2 8
ping_peer lan2 lan1 8

# iperf3 servers on the overlay addresses: lan2 on 22 and 80, lan1 on 22
# (--forceflush: its stdout is a file, so the "listening" line would wait
# in a buffer).
for spec in "lan2 22" "lan2 80" "lan1 22"; do
	read -r n p <<<"$spec"
	ns_bg "$n" "iperf3-$n-$p.log" iperf3 -s --forceflush -p "$p" -B "${IP4[$n]}" >/dev/null
done
for spec in "lan2 22" "lan2 80" "lan1 22"; do
	read -r n p <<<"$spec"
	wait_for_log "iperf3-$n-$p.log" "Server listening on $p" 10
done

# tcp_try <from> <to> <port>: one 1 s iperf3 run; sets TCP_OUT; true when
# it connected and transferred.
tcp_try() {
	TCP_OUT=$(ns_exec "$1" iperf3 -c "${IP4[$2]}" -p "$3" -t 1 --connect-timeout 2000 2>&1)
}
# tcp_dropped <from> <to> <port>: the connection attempt timed out, so
# its packets were dropped. iperf3's --connect-timeout sets ETIMEDOUT
# (net.c timeout_connect), which musl prints as "Operation timed out" and
# glibc as "Connection timed out"; only a positive timeout match counts.
# A busy server (another test running) is a scenario error, not a drop;
# any other failure (refused, no route) is simply not a drop.
tcp_dropped() {
	if tcp_try "$@"; then
		return 1
	fi
	if grep -qi 'busy' <<<"$TCP_OUT"; then
		lab_fail "TCP $1 -> $2:$3: the iperf3 server is busy: $TCP_OUT"
	fi
	grep -Eqi 'timed out|timeout' <<<"$TCP_OUT"
}
tcp_ok() {
	local LAB_ON_TIMEOUT="_acl_dump"
	lab_wait "$4" "TCP $1 -> $2:$3 to connect" tcp_try "$1" "$2" "$3"
	lab_log "TCP $1 -> $2:$3 ok"
}
tcp_drop() {
	local LAB_ON_TIMEOUT="_acl_dump"
	lab_wait "$4" "TCP $1 -> $2:$3 to be dropped (time out)" tcp_dropped "$1" "$2" "$3"
	lab_log "TCP $1 -> $2:$3 dropped"
}
_acl_dump() {
	echo "last iperf3 output: ${TCP_OUT:-}"
	lab_dump lan1 lan2
}

# Before the policy: every listener answers.
tcp_ok lan1 lan2 22 10
tcp_ok lan1 lan2 80 10
tcp_ok lan2 lan1 22 10

node_id() { ns_exec inet "$SRV" nodes list --state "$LAB_STATE/server" | awk -v n="$1" '$2 == n {print $1}'; }
ID1=$(node_id lan1)
ID2=$(node_id lan2)
[[ $ID1 =~ ^[0-9]+$ && $ID2 =~ ^[0-9]+$ ]] || lab_fail "no node IDs in nodes list: $ID1 $ID2"
cat >"$LAB_STATE/policy.json" <<EOF
{"rules": [{"src": ["node:$ID1"], "dst": ["node:$ID2"], "ports": ["22"], "proto": ["tcp"], "comment": "lan1 may ssh to lan2"}]}
EOF
ns_exec inet "$SRV" policy set "$LAB_STATE/policy.json" --state "$LAB_STATE/server" >/dev/null ||
	lab_fail "lochness-server policy set"
set_at=$(date +%s)
lab_log "policy set: node:$ID1 -> node:$ID2 TCP 22 only"

# Wait for the policy to reach both filters before asserting anything:
# ICMP is allowed neither way under it, so a ping that stops being
# answered shows the node's filter took the new rules (both answered
# before the policy).
no_ping() { ! ns_exec "$1" ping -c 1 -W 1 "${IP4[$2]}" >/dev/null 2>&1; }
LAB_ON_TIMEOUT="lab_dump lan1 lan2" lab_wait "$LIMIT" "the policy on lan2 (lan1's ping unanswered)" no_ping lan1 lan2
LAB_ON_TIMEOUT="lab_dump lan1 lan2" lab_wait "$LIMIT" "the policy on lan1 (lan2's ping unanswered)" no_ping lan2 lan1
lab_log "the policy was in force on both nodes $(($(date +%s) - set_at)) s after policy set (limit $LIMIT s)"
tcp_drop lan1 lan2 80 5
tcp_ok lan1 lan2 22 5
tcp_drop lan2 lan1 22 5
no_ping lan1 lan2 || lab_fail "lan1 -> lan2 ping passed again under a TCP-22-only policy"
lab_log "lan1 <-> lan2 pings dropped"
# The peers still see each other (visibility is per pair, either way).
meshed || lab_fail "the policy took a peer out of a netmap: $(cli lan1 status; cli lan2 status)"
