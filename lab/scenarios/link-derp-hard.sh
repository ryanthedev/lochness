#!/usr/bin/env bash
# link-derp-hard (plan 7 Phase 4): two linked servers whose nodes can
# only meet through both relays. Two independent lochness-servers in
# inet, A on $INET_IP (DERP region 900) and B on $INET_IP2 (region 901),
# linked with `link add-static` as in link-direct. Node a joins A and b
# joins B, each behind its own hard NAT (topo_nat hard: no direct path
# can be punched), so every packet between them goes a -> A's relay ->
# the link -> B's relay -> b. Checks:
#   - a and b ping each other over IPv6 both ways
#   - `lochness status` shows each side's own relay: a's path to b.b is
#     derp(900), b's path to a.a is derp(901)
#   - after IDLE (default 130) seconds with no traffic (the nodes' idle
#     sleep is 60 s), pings still get through both ways
# Unmodified node binaries; only the servers forward between relays.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=30 # seconds from the joins to the pings and derp paths
IDLE=${LINK_IDLE:-130}
topo_nat hard a b

SA=$LAB_STATE/srvA
SB=$LAB_STATE/srvB
srv_init() { # <state> <authfile>
	ns_exec inet "$SRV" init --state "$1" >/dev/null || lab_fail "init $1"
	ns_exec inet "$SRV" preauthkey create --reusable --state "$1" >"$2" || lab_fail "preauthkey $1"
	chmod 600 "$2"
}
srv_init "$SA" "$LAB_STATE/authA"
srv_init "$SB" "$LAB_STATE/authB"
link_self() { # <state>: "KEY PREFIX" from the `this server:` line of link list
	ns_exec inet "$SRV" link list --state "$1" | awk '/^this server:/ {sub(",", "", $4); print $4, $6}'
}
read -r KA PA <<<"$(link_self "$SA")"
read -r KB PB <<<"$(link_self "$SB")"
[ -n "$PA" ] && [ -n "$PB" ] || lab_fail "link list gave no key or prefix"

ns_bg inet serverA.log "$SRV" serve --state "$SA" --listen "$INET_IP:$PORT" >/dev/null
ns_bg inet serverB.log "$SRV" serve --state "$SB" --listen "$INET_IP2:$PORT" --derp-region-id 901 >/dev/null
wait_for_log serverA.log "serving on $INET_IP:$PORT, server key $KA" 10
wait_for_log serverB.log "serving on $INET_IP2:$PORT, server key $KB" 10

dump_all() {
	for f in serverA.log serverB.log; do echo "--- $f" >&2; cat "$LAB_LOGS/$f" >&2 || true; done
	lab_dump a b
}
LAB_ON_TIMEOUT=dump_all
URL=http://$INET_IP:$PORT
lab_join a "$LAB_STATE/authA"
URL=http://$INET_IP2:$PORT
lab_join b "$LAB_STATE/authB"
wait_for_log lochnessd-a.log "derp region 900 \(900a\): connected" 10
wait_for_log lochnessd-b.log "derp region 901 \(901a\): connected" 10
declare -A IP6
for n in a b; do IP6[$n]=$(cli "$n" ip -6); done
lab_log "a (A) ${IP6[a]}; b (B) ${IP6[b]}"

link_up() { # <state> <name> <peer key> <peer url> <peer prefix>
	local st=$1 name=$2
	ns_exec inet "$SRV" nodes set-tags --state "$st" 1 tag:shared >/dev/null
	ns_exec inet "$SRV" link add-static --state "$st" "$name" --peer-key "$3" --url "$4" --prefix "$5"
	ns_exec inet "$SRV" link export --state "$st" "$name" tag:shared
	ns_exec inet "$SRV" link allow --state "$st" "$name" --src "link:$name" --dst tag:shared --proto icmp
	ns_exec inet "$SRV" link allow --state "$st" "$name" --src tag:shared --dst "link:$name"
}
link_up "$SA" b "$KB" "http://$INET_IP2:$PORT" "$PB"
link_up "$SB" a "$KA" "http://$INET_IP:$PORT" "$PA"
linked=$(date +%s)
wait_for_log serverA.log "link b: connected to http://$INET_IP2:$PORT: 1 imported" 15
wait_for_log serverB.log "link a: connected to http://$INET_IP:$PORT: 1 imported" 15

lab_wait 15 "a to list b.b" status_has a '^peer: +b\.b '
lab_wait 15 "b to list a.a" status_has b '^peer: +a\.a '
ping_peer a b 15 "${IP6[b]}"
ping_peer b a 15 "${IP6[a]}"
wait_path a b.b "derp(900)" "$linked" "$LIMIT"
wait_path b a.a "derp(901)" "$linked" "$LIMIT"
for n in a b; do
	lab_log "$n: $(cli "$n" status | awk '/^peer:/')"
done
# Round trips through both relays (a short burst; the relays' budgets
# are far above it).
lab_log "a -> b: $(ns_exec a ping -c 20 -i 0.2 -q "${IP6[b]}" | tail -1)"

lab_log "idle for $IDLE s"
sleep "$IDLE"
for n in a b; do lab_log "$n after idle: $(cli "$n" status | awk '/^peer:/')"; done
ping_peer a b 15 "${IP6[b]}"
sleep "$IDLE"
ping_peer b a 15 "${IP6[a]}"
for n in a b; do lab_log "$n: $(cli "$n" status | awk '/^peer:/')"; done
grep -h "linkapi\|link [ab]:\|stats:" "$LAB_LOGS/serverA.log" "$LAB_LOGS/serverB.log" || true
lab_log "link-derp-hard ok"
