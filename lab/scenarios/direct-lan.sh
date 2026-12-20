#!/usr/bin/env bash
# direct-lan (plan 2 DW-5.2): nodes lan1 and lan2 on the same LAN as
# lochness-server (no NAT) join it. Each starts on the embedded DERP
# relay; disco pings over the WireGuard socket get pongs from the peer's
# LAN address, so `lochness status` shows the peer's path as
# direct(<its LAN address>:<its UDP port>), with a last pong in the JSON
# status, and the pair pings over the overlay. (The server's STUN
# responder, --stun-port 3478, answers each node with its own LAN
# address, so the endpoints it reports do not change.)
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=15 # seconds from the last join to direct paths and pings both ways
NODES=(lan1 lan2)
topo_lan 2
lab_server
for n in "${NODES[@]}"; do lab_join "$n"; done
joined=$(date +%s)

declare -A LANIP
for n in "${NODES[@]}"; do
	IP4[$n]=$(cli "$n" ip -4)
	LANIP[$n]=$(node_ip "$n")
	wait_for_log "lochnessd-$n.log" "derp region 900 \(900a\): connected" 10
done

for n in "${NODES[@]}"; do
	o=$(lab_other "$n" "${NODES[@]}")
	wait_path "$n" "$o" "direct(${LANIP[$o]}:" "$joined" "$LIMIT"
	grep -q '"last_pong"' <<<"$(cli "$n" status --json)" || lab_fail "$n: direct path without a last pong in the JSON status"
done

for n in "${NODES[@]}"; do
	ping_peer "$n" "$(lab_other "$n" "${NODES[@]}")" 1
done
took=$(($(date +%s) - joined))
[ "$took" -le "$LIMIT" ] || lab_fail "direct paths and pings took $took s, want within $LIMIT s"
lab_log "direct-lan ok ($took s after the last join)"
