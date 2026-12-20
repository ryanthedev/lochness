#!/usr/bin/env bash
# punch-matrix (plan 2 DW-6.2): five pairs of nodes, all joined to one
# lochness-server, each pair in its own network situation:
#   lan          lan1 and lan2 on the server's LAN, no NAT
#   easy+easy    ea and eb, each behind its own easy NAT (EIM)
#   easy+hard    ec behind an easy NAT, ha behind a hard one (EDM)
#   hard+hard    hb and hc, each behind its own hard NAT
#   blocked+lan  bl behind a NAT that drops all its UDP, and lan3
# Every pair must ping over the overlay both ways. lan and easy+easy must
# reach direct paths (CallMeMaybe punches the easy NATs); a hard NAT maps
# each destination to a new random port and the blocked NAT passes no UDP,
# so those pairs stay on the relay (derp(900)), which the table records
# (a direct path there would pass too). The table shows each side's path.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=15  # seconds from the last join to direct paths where they must be
SETTLE=12 # seconds after the last join before a relayed pair's path is read
ROWS=("lan lan1 lan2 direct" "easy+easy ea eb direct" "easy+hard ec ha any" "hard+hard hb hc any" "blocked+lan bl lan3 derp")
topo_lan 3
topo_nat easy ea eb ec
topo_nat hard ha hb hc
topo_nat blocked bl
lab_server
lab_nodes lan1 lan2 lan3 ea eb ec ha hb hc bl
joined=$(date +%s)

# want_prefix <node> <peer>: how the node's direct path to the peer starts.
want_prefix() {
	case $2 in
	lan*) echo "direct($(node_ip "$2"):" ;;
	*) echo "direct($(gw_wan_ip "$2"):" ;;
	esac
}

for row in "${ROWS[@]}"; do
	read -r name x y kind <<<"$row"
	if [ "$kind" = direct ]; then
		wait_path "$x" "$y" "$(want_prefix "$x" "$y")" "$joined" "$LIMIT"
		wait_path "$y" "$x" "$(want_prefix "$y" "$x")" "$joined" "$LIMIT"
	fi
done
while [ $(($(date +%s) - joined)) -lt "$SETTLE" ]; do sleep 0.5; done

table=$(printf '%-12s %-10s %-40s %-40s %s\n' PAIR NODES PATH-1 PATH-2 PING)
for row in "${ROWS[@]}"; do
	read -r name x y kind <<<"$row"
	ping_peer "$x" "$y"
	ping_peer "$y" "$x"
	px=$(peer_path "$x" "$y")
	py=$(peer_path "$y" "$x")
	if [ "$kind" = derp ] && { [ "$px" != "derp(900)" ] || [ "$py" != "derp(900)" ]; }; then
		lab_fail "$name: paths $px / $py, want derp(900) both ways"
	fi
	table+=$'\n'$(printf '%-12s %-10s %-40s %-40s %s' "$name" "$x+$y" "$x->$y $px" "$y->$x $py" "ok both ways")
done
echo "$table"
lab_log "punch-matrix ok"
