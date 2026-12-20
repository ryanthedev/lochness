#!/usr/bin/env bash
# punch-easy (plan 2 DW-6.1): nodes a and b, each behind its own easy NAT
# (MASQUERADE: endpoint-independent mapping, conntrack filtering), join
# lochness-server in the internet namespace. Their netmap endpoints are
# private 10.0.x.2 addresses plus the public mapping STUN found, so each
# starts on the embedded DERP relay (connmgr logs "path derp(900)"); the
# CallMeMaybe each sends over DERP makes both sides ping the other's
# public mapping at once, which opens both NATs, and `lochness status`
# shows the peer's path as direct(<its router's WAN address>:PORT) within
# 10 s of the last join. The pair then pings over the overlay.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=10 # seconds from the last join to direct paths both ways
NODES=(a b)
topo_nat easy a b
lab_server
lab_nodes "${NODES[@]}"
joined=$(date +%s)
for n in "${NODES[@]}"; do
	wait_for_log "lochnessd-$n.log" "derp region 900 \(900a\): connected" 10
done

for n in "${NODES[@]}"; do
	o=$(lab_other "$n" "${NODES[@]}")
	want="direct($(gw_wan_ip "$o"):"
	wait_path "$n" "$o" "$want" "$joined" "$LIMIT"
	# It started on the relay: the derp path was logged before the direct one
	# (the probe loop logs path changes once a second).
	wait_for_log "lochnessd-$n.log" "path direct\\(" 3
	log=$LAB_LOGS/lochnessd-$n.log
	d=$(grep -n -m1 "path derp(900)" "$log" | cut -d: -f1 || true)
	x=$(grep -n -m1 "path direct(" "$log" | cut -d: -f1 || true)
	[ -n "$d" ] && [ -n "$x" ] && [ "$d" -lt "$x" ] || {
		cat "$log" >&2
		lab_fail "$n: no derp path logged before the direct one"
	}
done
for n in "${NODES[@]}"; do
	ping_peer "$n" "$(lab_other "$n" "${NODES[@]}")"
	# The tunnel coming up is no network change: no rebind.
	if grep -q "link change:" "$LAB_LOGS/lochnessd-$n.log"; then
		lab_dump "$n"
		lab_fail "$n: rebound without a network change"
	fi
done
took=$(($(date +%s) - joined))
lab_log "punch-easy ok ($took s after the last join)"
