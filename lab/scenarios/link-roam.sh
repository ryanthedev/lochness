#!/usr/bin/env bash
# link-roam (plan 7 Phase 3): roam with the peer across a link. Two
# independent lochness-servers in inet (A on $INET_IP, B on $INET_IP2),
# lan1 on A and lan2 on B, both on the public LAN (topo_lan: a static
# link has no relay path between the networks yet, so the pair goes
# direct), linked with `link add-static` as in link-direct. Once both
# are direct, lan1's LAN address changes (the old one removed,
# 203.0.113.200 added, as in roam) with the daemons left running. lan1
# tells A its new endpoint; A's feed sends B that one node as an Upsert
# (no new snapshot: B's feed stays connected, which the scenario checks);
# B pushes it to lan2. Within LIMIT seconds lan2 is direct to the new
# address, lan1 to lan2 again, and both ping over IPv6.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=20 # seconds from the move to the new direct paths (roam allows 15 on one server)
NEW=203.0.113.200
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
wait_for_log serverB.log "link a: connected to http://$INET_IP:$PORT: 1 imported" 15
wait_for_log serverA.log "link b: connected to http://$INET_IP2:$PORT: 1 imported" 15

L1=$(node_ip lan1)
L2=$(node_ip lan2)
wait_path lan2 lan1.a "direct($L1:" "$joined" 30
wait_path lan1 lan2.b "direct($L2:" "$joined" 30
ping_peer lan1 lan2 15 "${IP6[lan2]}"
pids=$(ip netns pids ln-lan1 | sort | tr '\n' ' ')

ns_exec lan1 ip addr del "$L1/24" dev eth0
ns_exec lan1 ip addr add "$NEW/24" dev eth0
moved=$(date +%s)
lab_log "lan1 moved from $L1 to $NEW"
# lan2's netmap lists the new endpoint (an "endpoints" array element; the
# path's "addr" could come from WireGuard roaming alone): B got it over
# the link.
netmap_lists_new() { grep -Eq '^ *"'"${NEW//./\\.}"':[0-9]+",?$' <<<"$(cli lan2 status --json)"; }
lab_wait "$LIMIT" "lan2's netmap to list lan1.a at $NEW" netmap_lists_new
lab_log "lan2: netmap lists lan1.a at $NEW ($(($(date +%s) - moved)) s)"
wait_path lan2 lan1.a "direct($NEW:" "$moved" "$LIMIT"
wait_path lan1 lan2.b "direct($L2:" "$moved" "$LIMIT"
ping_peer lan1 lan2 15 "${IP6[lan2]}"
ping_peer lan2 lan1 15 "${IP6[lan1]}"
took=$(($(date +%s) - moved))
[ "$(ip netns pids ln-lan1 | sort | tr '\n' ' ')" = "$pids" ] || lab_fail "lan1's processes changed"
# The new endpoint crossed as a delta on the feed that was up: B connected
# its feed from A once, and resynced never.
n=$(grep -c "link a: connected to" "$LAB_LOGS/serverB.log" || true)
[ "$n" = 1 ] || { dump_all; lab_fail "B connected its feed from A $n times, want 1 (no redial, no resync)"; }
grep -h "linkapi\|link [ab]:" "$LAB_LOGS/serverA.log" "$LAB_LOGS/serverB.log" || true
lab_log "link-roam ok ($took s after the move)"
