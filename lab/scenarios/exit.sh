#!/usr/bin/env bash
# exit (plan 3 DW-7.1, DW-7.2, DW-7.8, DW-7.9): exit nodes on real TUNs.
#   lan1 (E)  exit node on the internet bridge, with a LAN behind eth1
#             (192.168.7.0/24, host elan at .5, not advertised) and a
#             second one behind eth2 (10.9.0.0/24, host esub at .5,
#             advertised and approved as a subnet route)
#   cl (C)    client behind its own NAT router gw-cl, strict rp_filter,
#             lochnessd --max-flows 1024 (the iOS flow table)
#   web       the "internet host" 8.8.8.8, routed through inet: iperf3
#             (TCP and UDP) and labdns (every A query -> 8.8.8.8), which
#             is both C's and E's host resolver
# The policy grants C only "internet". With C using E:
#   C resolves example.com through E, and no port-53 packet leaves C's
#     uplink (tcpdump on gw-cl's lan side)
#   C reaches web through E (web sees E's address), its control and DERP
#     sessions stay up (status keeps answering, peer lan1 listed) and the
#     marked replies pass the strict rp_filter
#   C cannot reach E's overlay address, elan, or esub (E's subnet route)
#   5000 short UDP flows and a long-lived one (iperf3 -u -R) to web: the
#     long flow's replies all arrive; a TCP download (iperf3 -R) completes
# E off (lochness down): C cannot reach web, and nothing to web leaves
# C's uplink (fail closed); C's control session recovers (status
# answers); choosing no exit node reaches web directly again (web sees
# gw-cl's address).
# Restarts with C using E and control blocked in gw-cl: (a) SIGKILL: the
#   table 5270 rules and unreachable defaults stay, nothing to web and no
#   port-53 packet leaves C's uplink, and C reaches web through E once
#   control is back; (b) SIGKILL then lochness down: direct internet (no
#   blackhole); (c) SIGTERM: closed again until control is back.
# Rework (plan 3 rows 166+): (d) SIGKILL, then lochness's rules, table
#   5270 and connmark rules flushed (an empty kernel, the journal kept, as
#   after a reboot): closed again, nothing leaves in clear; (e) SIGKILL,
#   then lochness down as soon as the daemon answers (before its start's
#   fail-closed apply may have run): direct internet; (f) with
#   --exit-node-allow-lan, SIGKILL: cl's LAN (gw-cl) stays reachable,
#   nothing else leaves.
# Not run by its author (the lab is shared): see lab/README.md.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

WEB=8.8.8.8
ELAN=192.168.7.5
ESUB=10.9.0.5
SUBNET=10.9.0.0/24
topo_lan 1
topo_nat easy cl
GW_LAN=lan # gw-cl's interface to C (topo_nat)

# web: 8.8.8.8/24 behind inet, which routes for it.
_topo_add_ns web
ip link add lnx-web netns ln-inet type veth peer name eth0 netns ln-web
ip -n ln-inet addr add 8.8.8.1/24 dev lnx-web
ip -n ln-inet link set lnx-web up
ip -n ln-web addr add "$WEB/24" dev eth0
ip -n ln-web link set eth0 up
ip -n ln-web route add default via 8.8.8.1
ip netns exec ln-inet sysctl -qw net.ipv4.ip_forward=1
ip -n ln-lan1 route add 8.8.8.0/24 via "$INET_IP"
ip -n ln-gw-cl route add 8.8.8.0/24 via "$INET_IP"

# E's two LANs.
lan_host() { # <ns> <E's iface> <E's address/24> <host address/24>
	_topo_add_ns "$1"
	ip link add "lnh-$1" netns ln-lan1 type veth peer name eth0 netns "ln-$1"
	ip -n ln-lan1 link set "lnh-$1" name "$2"
	ip -n ln-lan1 addr add "$3" dev "$2"
	ip -n ln-lan1 link set "$2" up
	ip -n "ln-$1" addr add "$4" dev eth0
	ip -n "ln-$1" link set eth0 up
	ip -n "ln-$1" route add default via "${3%/*}"
}
lan_host elan eth1 192.168.7.1/24 "$ELAN/24"
lan_host esub eth2 10.9.0.1/24 "$ESUB/24"

for n in lan1 cl; do
	printf 'nameserver %s\noptions timeout:2\n' "$WEB" >"$(ns_etc "$n")/resolv.conf"
done
ns_bg web labdns.log "$LAB_BIN/labdns" -listen "$WEB:53" -a "$WEB" >/dev/null
wait_for_log labdns.log "labdns: listening on $WEB:53" 10
ns_bg web iperf3-web.log iperf3 -s --forceflush -B "$WEB" >/dev/null
wait_for_log iperf3-web.log "Server listening on" 10
for h in elan esub; do
	ns_bg "$h" "iperf3-$h.log" iperf3 -s --forceflush >/dev/null
	wait_for_log "iperf3-$h.log" "Server listening on" 10
done
for k in all default eth0; do
	ns_exec cl sysctl -qw "net.ipv4.conf.$k.rp_filter=1" || lab_fail "rp_filter=1 on cl ($k)"
done

lab_server
DFLAGS[cl]="--max-flows 1024"
lab_nodes lan1 cl
grep -q "packet filter: a flow table of 1024 flows" "$LAB_LOGS/lochnessd-cl.log" ||
	lab_fail "cl's flow table is not the iOS size: $(cat "$LAB_LOGS/lochnessd-cl.log")"
ns_bg lan1 iperf3-lan1.log iperf3 -s --forceflush -B "${IP4[lan1]}" >/dev/null
wait_for_log iperf3-lan1.log "Server listening on" 10
meshed() { status_has lan1 '^peer: +cl ' && status_has cl '^peer: +lan1 '; }
LAB_ON_TIMEOUT="lab_dump lan1 cl" lab_wait 10 "lan1 and cl to list each other" meshed

srv() { ns_exec inet "$SRV" "$@" --state "$LAB_STATE/server"; }
node_id() { srv nodes list | awk -v n="$1" '$2 == n {print $1}'; }
IDE=$(node_id lan1)
IDC=$(node_id cl)
[[ $IDE =~ ^[0-9]+$ && $IDC =~ ^[0-9]+$ ]] || lab_fail "no node IDs in nodes list: $IDE $IDC"
UP_OUT=$(cli lan1 up --advertise-exit-node --advertise-routes "$SUBNET" 2>&1) || lab_fail "lan1: up --advertise-exit-node: $UP_OUT"
# Both flags together are refused at up (DW-7.7).
if out=$(cli lan1 up --exit-node cl 2>&1); then
	lab_fail "lan1: up --exit-node while offering one succeeded: $out"
fi
offered() { srv routes list | grep -Eq "^$IDE +lan1 +0\.0\.0\.0/0"; }
LAB_ON_TIMEOUT="lab_dump lan1" lab_wait 10 "lan1's exit offer in routes list" offered
srv routes approve "$IDE" 0.0.0.0/0 >/dev/null || lab_fail "routes approve 0.0.0.0/0"
srv routes approve "$IDE" "$SUBNET" >/dev/null || lab_fail "routes approve $SUBNET"
cat >"$LAB_STATE/policy.json" <<EOF
{"rules": [{"src": ["node:$IDC"], "dst": ["internet"], "comment": "cl may use lan1 as its exit node"}]}
EOF
srv policy set "$LAB_STATE/policy.json" >/dev/null || lab_fail "lochness-server policy set"
LAB_ON_TIMEOUT="lab_dump lan1 cl" lab_wait 10 "lan1's exit offer at cl" status_has cl '^routes: +lan1 .*0\.0\.0\.0/0'

ns_bg gw-cl tcpdump-dns.log tcpdump -n -l -i "$GW_LAN" udp port 53 >/dev/null
wait_for_log tcpdump-dns.log "listening on" 10
UP_OUT=$(cli cl up --exit-node lan1 2>&1) || lab_fail "cl: up --exit-node lan1: $UP_OUT"
lab_log "cl uses lan1 as its exit node"

# tcp_try <from> <addr> [iperf3 args]: one short iperf3 run; sets TCP_OUT.
tcp_try() {
	local from=$1 addr=$2
	shift 2
	TCP_OUT=$(ns_exec "$from" iperf3 -c "$addr" -t 1 --connect-timeout 2000 "$@" 2>&1)
}
not_reached() { ! tcp_try "$@"; }
_dump() {
	echo "last iperf3 output: ${TCP_OUT:-}"
	ns_exec cl ip rule || true
	ns_exec cl ip route show table 5270 || true
	ns_exec lan1 iptables -t nat -S POSTROUTING || true
	lab_dump lan1 cl
}
resolves() {
	local out
	out=$(ns_exec cl nslookup example.com 2>&1 || true)
	grep -q "Address: *$WEB" <<<"$out"
}
LAB_ON_TIMEOUT=_dump lab_wait 15 "cl to resolve example.com through lan1" resolves
LAB_ON_TIMEOUT=_dump lab_wait 15 "cl -> web through lan1" tcp_try cl "$WEB"
IP_LAN1=$(node_ip lan1)
grep -q "Accepted connection from $IP_LAN1" "$LAB_LOGS/iperf3-web.log" ||
	lab_fail "web did not see lan1's address ($IP_LAN1): $(cat "$LAB_LOGS/iperf3-web.log")"
lab_log "cl -> web ok through lan1 (source $IP_LAN1); example.com resolved through lan1"
# Row 134: table 5270 holds the fail-closed unreachable default (both
# families) while an exit node is chosen, beside the TUN's own defaults.
unreachable_in() { ns_exec cl "$@" route show table 5270 | grep -q '^unreachable default '; }
if ! unreachable_in ip -4 || ! unreachable_in ip -6; then
	lab_fail "no unreachable default in cl's table 5270: $(ns_exec cl ip route show table 5270; ns_exec cl ip -6 route show table 5270)"
fi
lab_log "cl: table 5270 holds the unreachable defaults"
status_has cl '^peer: +lan1 ' || lab_fail "cl lost lan1 while using it: $(cli cl status)"
status_lacks cl '^warning:' || lab_fail "cl warns while using its exit node: $(cli cl status)"

# DW-7.8: the "internet" grant opens nothing else on lan1's side.
# Only a connect that times out counts (a refusal would mean it got
# through); each target has an iperf3 server.
dropped() { not_reached "$@" && grep -Eqi 'timed out|timeout' <<<"$TCP_OUT"; }
for target in "${IP4[lan1]}" "$ELAN" "$ESUB"; do
	LAB_ON_TIMEOUT=_dump lab_wait 10 "cl -> $target to be dropped" dropped cl "$target"
	lab_log "cl -> $target dropped"
done

# DW-7.9: 5000 short UDP flows during a long-lived one.
ns_bg cl iperf3-long.log iperf3 -c "$WEB" -u -R -b 200K -t 20 --forceflush >/dev/null
wait_for_log iperf3-long.log "Connecting to host" 10
ns_exec cl bash -c "for i in \$(seq 5000); do echo x >/dev/udp/$WEB/9; done" 2>/dev/null ||
	lab_fail "cl: the short UDP flows"
LAB_ON_TIMEOUT=_dump lab_wait 40 "the long-lived UDP flow to end" grep -q "receiver" "$LAB_LOGS/iperf3-long.log"
lost=$(awk '/receiver/ {for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+\/[0-9]+$/) print $i}' "$LAB_LOGS/iperf3-long.log" | tail -n 1)
[[ $lost =~ ^0/[1-9][0-9]*$ ]] || lab_fail "the long-lived flow lost replies ($lost): $(cat "$LAB_LOGS/iperf3-long.log")"
lab_log "long-lived UDP flow: $lost lost during 5000 short flows"
LAB_ON_TIMEOUT=_dump lab_wait 15 "a TCP download from web through lan1" tcp_try cl "$WEB" -R -t 3
lab_log "TCP download through lan1 ok"

# DW-7.1: no port-53 packet on C's uplink.
dns_packets=$(grep -c ' > ' "$LAB_LOGS/tcpdump-dns.log" || true)
[ "$dns_packets" = 0 ] || lab_fail "port-53 packets left cl's uplink: $(cat "$LAB_LOGS/tcpdump-dns.log")"
lab_log "no port-53 packet on cl's uplink"

# DW-7.2: lan1 off. Nothing to web may leave cl's own uplink.
ns_bg gw-cl tcpdump-web.log tcpdump -n -l -i "$GW_LAN" host "$WEB" >/dev/null
wait_for_log tcpdump-web.log "listening on" 10
cli lan1 down >/dev/null || lab_fail "lochness down on lan1"
LAB_ON_TIMEOUT=_dump lab_wait 15 "cl -> web to stop with lan1 down" not_reached cl "$WEB"
for _ in 1 2 3; do
	tcp_try cl "$WEB" && lab_fail "cl reached web with its exit node down: $TCP_OUT"
done
web_packets=$(grep -c ' > ' "$LAB_LOGS/tcpdump-web.log" || true)
[ "$web_packets" = 0 ] || lab_fail "traffic to web leaked on cl's uplink: $(cat "$LAB_LOGS/tcpdump-web.log")"
lab_log "lan1 down: cl cannot reach web, nothing leaked on its uplink"
LAB_ON_TIMEOUT=_dump lab_wait 15 "cl's control session (status answers)" status_has cl '^state: +Running'
UP_OUT=$(cli cl up --exit-node "" 2>&1) || lab_fail "cl: up --exit-node \"\": $UP_OUT"
direct() { tcp_try cl "$WEB" && grep -q "Accepted connection from $(gw_wan_ip cl)" "$LAB_LOGS/iperf3-web.log"; }
LAB_ON_TIMEOUT=_dump lab_wait 15 "cl -> web directly (from gw-cl's address)" direct
lab_log "no exit node: cl reaches web directly again"
unreachable_gone() { ! unreachable_in ip -4 && ! unreachable_in ip -6; }
LAB_ON_TIMEOUT=_dump lab_wait 10 "the unreachable defaults to leave cl's table 5270" unreachable_gone
lab_log "no exit node: the unreachable defaults are gone"

# Daemon restarts with the exit node chosen (fix round 2, plan 3 row 165).
# Control (and the embedded DERP: the same port) is blocked in gw-cl, so
# the restarted daemon cannot reach the server.
cli lan1 up >/dev/null || lab_fail "lochness up again on lan1"
UP_OUT=$(cli cl up --exit-node lan1 2>&1) || lab_fail "cl: up --exit-node lan1 again: $UP_OUT"
accepted_from_lan1() { grep -c "Accepted connection from $IP_LAN1" "$LAB_LOGS/iperf3-web.log" || true; }
via_lan1() { # cl reaches web and web sees lan1's address once more than $BASE
	tcp_try cl "$WEB" && [ "$(accepted_from_lan1)" -gt "$BASE" ]
}
BASE=$(accepted_from_lan1)
LAB_ON_TIMEOUT=_dump lab_wait 20 "cl -> web through lan1 again" via_lan1
block_control() { ns_exec gw-cl iptables -I FORWARD -d "$INET_IP" -p tcp --dport "$PORT" -j DROP; }
unblock_control() { ns_exec gw-cl iptables -D FORWARD -d "$INET_IP" -p tcp --dport "$PORT" -j DROP; }
table_closed() { # the policy rules and both unreachable defaults
	ns_exec cl ip -4 rule | grep -q 'lookup 5270' && ns_exec cl ip -6 rule | grep -q 'lookup 5270' &&
		unreachable_in ip -4 && unreachable_in ip -6
}
MARK=0x2000000
# empty_kernel: cl's policy rules, table 5270 and connmark rules gone
# (the journal still lists them).
empty_kernel() {
	local fam bin
	for fam in -4 -6; do
		for _ in 1 2 3 4; do
			ns_exec cl ip "$fam" rule del not fwmark "$MARK/$MARK" table 5270 priority 5270 2>/dev/null || break
		done
		ns_exec cl ip "$fam" route flush table 5270 || lab_fail "flushing cl's table 5270 ($fam)"
	done
	for bin in iptables ip6tables; do
		ns_exec cl "$bin" -w -t mangle -D OUTPUT -m mark --mark "$MARK/$MARK" -j CONNMARK --save-mark --nfmask "$MARK" --ctmask "$MARK" ||
			lab_fail "$bin: cl's connmark save rule"
		ns_exec cl "$bin" -w -t mangle -D PREROUTING -m connmark --mark "$MARK/$MARK" -j CONNMARK --restore-mark --nfmask "$MARK" --ctmask "$MARK" ||
			lab_fail "$bin: cl's connmark restore rule"
	done
	! table_closed || lab_fail "cl's table 5270 still closed after emptying it"
	lab_log "cl: policy rules, table 5270 and connmark rules flushed (journal kept)"
}
RESTARTS=0
# restart_closed <kill|empty|term>: restarts cl's lochnessd with control
# blocked; checks that nothing to web and no port-53 packet leaves cl's
# uplink and that the table stays closed.
restart_closed() {
	RESTARTS=$((RESTARTS + 1))
	local dump=tcpdump-restart-$RESTARTS.log
	ns_bg gw-cl "$dump" tcpdump -n -l -i "$GW_LAN" "host $WEB or port 53" >/dev/null
	wait_for_log "$dump" "listening on" 10
	block_control || lab_fail "blocking control in gw-cl"
	if [ "$1" = term ]; then
		lab_stop "${PID[cl]}" "cl's lochnessd"
	else
		kill -KILL "${PID[cl]}"
		lab_wait 5 "cl's lochnessd to die on SIGKILL" _lab_gone "${PID[cl]}"
	fi
	[ "$1" != empty ] || empty_kernel
	PID[cl]=$(lab_daemon cl "lochnessd-cl-$RESTARTS.log" </dev/null)
	LAB_ON_TIMEOUT=_dump lab_wait 10 "cl's table 5270 closed after the restart ($1)" table_closed
	for _ in 1 2 3; do
		tcp_try cl "$WEB" && lab_fail "cl reached web with control unreachable after a restart ($1): $TCP_OUT"
		ns_exec cl nslookup example.com >/dev/null 2>&1 || true # drop: must fail, checked on the wire
	done
	table_closed || lab_fail "cl's table 5270 opened while control was unreachable ($1)"
	local leaked
	leaked=$(grep -c ' > ' "$LAB_LOGS/$dump" || true)
	[ "$leaked" = 0 ] || lab_fail "after a restart ($1) packets left cl's uplink in clear: $(cat "$LAB_LOGS/$dump")"
	lab_log "restart ($1): control unreachable, table 5270 closed, nothing to web or port 53 on cl's uplink"
}
# (a) SIGKILL, control unreachable, then control back.
restart_closed kill
unblock_control || lab_fail "unblocking control in gw-cl"
BASE=$(accepted_from_lan1)
LAB_ON_TIMEOUT=_dump lab_wait 30 "cl -> web through lan1 after control is back" via_lan1
lab_log "restart (kill): control back, cl reaches web through lan1"
# (b) SIGKILL, then lochness down before control is reached: direct
# internet, no blackhole (F3).
restart_closed kill
cli cl down >/dev/null || lab_fail "lochness down on cl after the restart"
LAB_ON_TIMEOUT=_dump lab_wait 15 "cl -> web directly after down (from gw-cl's address)" direct
lab_log "restart (kill) then down: cl reaches web directly"
unblock_control || lab_fail "unblocking control in gw-cl"
cli cl up >/dev/null || lab_fail "lochness up on cl after down"
BASE=$(accepted_from_lan1)
LAB_ON_TIMEOUT=_dump lab_wait 30 "cl -> web through lan1 after up" via_lan1
# (c) a clean restart (SIGTERM): closed again until control is back.
restart_closed term
unblock_control || lab_fail "unblocking control in gw-cl"
BASE=$(accepted_from_lan1)
LAB_ON_TIMEOUT=_dump lab_wait 30 "cl -> web through lan1 after a clean restart" via_lan1
lab_log "restart (term): control back, cl reaches web through lan1"
# (d) SIGKILL and an empty kernel with the journal kept: closed again.
restart_closed empty
unblock_control || lab_fail "unblocking control in gw-cl"
BASE=$(accepted_from_lan1)
LAB_ON_TIMEOUT=_dump lab_wait 30 "cl -> web through lan1 after the empty-kernel restart" via_lan1
lab_log "restart (empty kernel): control back, cl reaches web through lan1"
# (e) SIGKILL, then lochness down as soon as the daemon answers: direct.
block_control || lab_fail "blocking control in gw-cl"
kill -KILL "${PID[cl]}"
lab_wait 5 "cl's lochnessd to die on SIGKILL" _lab_gone "${PID[cl]}"
RESTARTS=$((RESTARTS + 1))
PID[cl]=$(lab_daemon cl "lochnessd-cl-$RESTARTS.log" </dev/null)
down_now() { cli cl down >/dev/null 2>&1; }
LAB_ON_TIMEOUT=_dump lab_wait 10 "lochness down on cl right after the restart" down_now
LAB_ON_TIMEOUT=_dump lab_wait 15 "cl -> web directly after an immediate down (from gw-cl's address)" direct
no_rule() { ! ns_exec cl ip -4 rule | grep -q 'lookup 5270' && ! ns_exec cl ip -6 rule | grep -q 'lookup 5270'; }
LAB_ON_TIMEOUT=_dump lab_wait 10 "lochness's rules to leave cl" no_rule
lab_log "restart (kill) then an immediate down: cl reaches web directly, no rule to table 5270 left"
unblock_control || lab_fail "unblocking control in gw-cl"
cli cl up >/dev/null || lab_fail "lochness up on cl after the immediate down"
BASE=$(accepted_from_lan1)
LAB_ON_TIMEOUT=_dump lab_wait 30 "cl -> web through lan1 after up" via_lan1
# (f) --exit-node-allow-lan, SIGKILL: the LAN stays, nothing else leaves.
CL_GW=$(ns_exec cl ip -4 route show default | awk '{print $3; exit}')
[ -n "$CL_GW" ] || lab_fail "cl has no default gateway"
lan_ok() { ns_exec cl ping -c 1 -W 1 "$CL_GW" >/dev/null 2>&1; }
UP_OUT=$(cli cl up --exit-node lan1 --exit-node-allow-lan 2>&1) || lab_fail "cl: up --exit-node-allow-lan: $UP_OUT"
LAB_ON_TIMEOUT=_dump lab_wait 15 "cl's LAN ($CL_GW) with --exit-node-allow-lan" lan_ok
restart_closed kill
LAB_ON_TIMEOUT=_dump lab_wait 15 "cl's LAN ($CL_GW) after the restart with --exit-node-allow-lan" lan_ok
tcp_try cl "$WEB" && lab_fail "cl reached web with control unreachable after the allow-LAN restart: $TCP_OUT"
lab_log "restart (kill) with --exit-node-allow-lan: the LAN stays reachable, web does not"
unblock_control || lab_fail "unblocking control in gw-cl"
BASE=$(accepted_from_lan1)
LAB_ON_TIMEOUT=_dump lab_wait 30 "cl -> web through lan1 after the allow-LAN restart" via_lan1
lab_log "exit: PASS"
