#!/usr/bin/env bash
# link-direct (plan 7 Phase 1): two independent lochness-servers in inet,
# A on $INET_IP and B on $INET_IP2 (each its own state, server key and
# ULA /48; both keep the default IPv4 pool, so the networks' IPv4
# addresses collide and only IPv6 crosses the link). lan1 joins A, lan2
# joins B, both on the public LAN (topo_lan: a static link has no relay
# path between the networks, so the pair must go direct). Each admin
# links its server to the other with `link add-static` (the other's key
# and /48 from its `link list`), exports tag:shared and allows ICMP and
# TCP 80 from the link to tag:shared, and tag:shared out to the link.
# Checks:
#   - lan1 lists lan2.b and lan2 lists lan1.a; each pings the other's
#     IPv6 overlay address; `lochness status` shows the path direct(...)
#   - TCP 80 connects both ways; TCP 22 is dropped both ways (no rule
#     allows it, though both are peers)
#   - `link remove` on A takes the peers out of both netmaps.
# Unmodified node binaries; only the servers know about links.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=30 # seconds from the joins to the peers and direct paths
topo_lan 2

SA=$LAB_STATE/srvA
SB=$LAB_STATE/srvB
srv_init() { # <state> <authfile>
	ns_exec inet "$SRV" init --state "$1" >/dev/null || lab_fail "init $1"
	ns_exec inet "$SRV" preauthkey create --reusable --state "$1" >"$2" || lab_fail "preauthkey $1"
	chmod 600 "$2"
}
srv_init "$SA" "$LAB_STATE/authA"
srv_init "$SB" "$LAB_STATE/authB"
# link_self <state>: "KEY PREFIX" from the `this server:` line of link list.
link_self() {
	ns_exec inet "$SRV" link list --state "$1" | awk '/^this server:/ {sub(",", "", $4); print $4, $6}'
}
read -r KA PA <<<"$(link_self "$SA")"
read -r KB PB <<<"$(link_self "$SB")"
[ -n "$PA" ] && [ -n "$PB" ] || lab_fail "link list gave no key or prefix"
lab_log "A: $KA $PA; B: $KB $PB"

ns_bg inet serverA.log "$SRV" serve --state "$SA" --listen "$INET_IP:$PORT" >/dev/null
ns_bg inet serverB.log "$SRV" serve --state "$SB" --listen "$INET_IP2:$PORT" --derp-region-id 901 >/dev/null
wait_for_log serverA.log "serving on $INET_IP:$PORT, server key $KA" 10
wait_for_log serverB.log "serving on $INET_IP2:$PORT, server key $KB" 10

dump_all() {
	for f in serverA.log serverB.log; do echo "--- $f" >&2; cat "$LAB_LOGS/$f" >&2 || true; done
	ns_exec inet "$SRV" link list --state "$SA" >&2 || true
	ns_exec inet "$SRV" link list --state "$SB" >&2 || true
	lab_dump lan1 lan2
}
LAB_ON_TIMEOUT=dump_all
URL=http://$INET_IP:$PORT
lab_join lan1 "$LAB_STATE/authA"
URL=http://$INET_IP2:$PORT
lab_join lan2 "$LAB_STATE/authB"
joined=$(date +%s)
declare -A IP6
for n in lan1 lan2; do IP6[$n]=$(cli "$n" ip -6); done
lab_log "lan1 (A) ${IP6[lan1]}; lan2 (B) ${IP6[lan2]}"

# link_up <state> <name> <peer key> <peer url> <peer prefix>
link_up() {
	local st=$1 name=$2
	ns_exec inet "$SRV" nodes set-tags --state "$st" 1 tag:shared >/dev/null
	ns_exec inet "$SRV" link add-static --state "$st" "$name" --peer-key "$3" --url "$4" --prefix "$5"
	ns_exec inet "$SRV" link export --state "$st" "$name" tag:shared
	ns_exec inet "$SRV" link allow --state "$st" "$name" --src "link:$name" --dst tag:shared --proto icmp
	ns_exec inet "$SRV" link allow --state "$st" "$name" --src "link:$name" --dst tag:shared --ports 80 --proto tcp
	ns_exec inet "$SRV" link allow --state "$st" "$name" --src tag:shared --dst "link:$name"
}
link_up "$SA" b "$KB" "http://$INET_IP2:$PORT" "$PB"
link_up "$SB" a "$KA" "http://$INET_IP:$PORT" "$PA"
wait_for_log serverA.log "link b: connected to http://$INET_IP2:$PORT: 1 imported" 15
wait_for_log serverB.log "link a: connected to http://$INET_IP:$PORT: 1 imported" 15

lab_wait 15 "lan1 to list lan2.b" status_has lan1 '^peer: +lan2\.b '
lab_wait 15 "lan2 to list lan1.a" status_has lan2 '^peer: +lan1\.a '
ping_peer lan1 lan2 15 "${IP6[lan2]}"
ping_peer lan2 lan1 15 "${IP6[lan1]}"
wait_path lan1 lan2.b "direct(" "$joined" "$LIMIT"
wait_path lan2 lan1.a "direct(" "$joined" "$LIMIT"
for n in lan1 lan2; do
	lab_log "$n status:"
	cli "$n" status
done

# TCP: iperf3 servers on both IPv6 overlay addresses, ports 80 and 22.
for n in lan1 lan2; do
	for p in 80 22; do
		ns_bg "$n" "iperf3-$n-$p.log" iperf3 -s --forceflush -p "$p" -B "${IP6[$n]}" >/dev/null
	done
done
for n in lan1 lan2; do
	for p in 80 22; do wait_for_log "iperf3-$n-$p.log" "Server listening on $p" 10; done
done
tcp_try() { TCP_OUT=$(ns_exec "$1" iperf3 -c "${IP6[$2]}" -p "$3" -t 1 --connect-timeout 2000 2>&1); }
# A drop is a connect that timed out (as acl.sh): refused or no route is not.
tcp_dropped() {
	if tcp_try "$@"; then return 1; fi
	grep -Eqi 'timed out|timeout' <<<"$TCP_OUT"
}
for pair in "lan1 lan2" "lan2 lan1"; do
	read -r from to <<<"$pair"
	lab_wait 10 "TCP $from -> $to:80 to connect" tcp_try "$from" "$to" 80
	lab_log "TCP $from -> $to:80 ok"
	lab_wait 10 "TCP $from -> $to:22 to be dropped" tcp_dropped "$from" "$to" 22
	lab_log "TCP $from -> $to:22 dropped"
done
for n in lan1 lan2; do lab_log "$n: $(cli "$n" status | awk '/^filter:/')"; done

# Unlink from one side: both lose the peer.
ns_exec inet "$SRV" link remove --state "$SA" b
lab_wait 10 "lan1 to drop lan2.b" status_lacks lan1 '^peer: +lan2\.b '
lab_wait 10 "lan2 to drop lan1.a" status_lacks lan2 '^peer: +lan1\.a '
grep -h "linkapi\|link [ab]:" "$LAB_LOGS/serverA.log" "$LAB_LOGS/serverB.log" || true
lab_log "link-direct ok ($(($(date +%s) - joined)) s after the joins)"
