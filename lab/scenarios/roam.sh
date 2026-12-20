#!/usr/bin/env bash
# roam (plan 2 DW-6.5): lan1 and lan2 on the server's LAN reach a direct
# path. Then lan1's LAN address changes (the old one removed, a new one
# 203.0.113.200 added, as a laptop moving networks would see it), with the
# daemons left running. lan1's link monitor notices; lochnessd rebinds its
# UDP socket, redials the relay and reopens the control stream (their
# local address is gone), STUN finds the new endpoint and the server
# passes it to lan2. Within 15 s both sides are direct again on the new
# address and the overlay pings work; the lochnessd process of lan1 is the
# same one (no restart).
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=15
NEW=203.0.113.200
topo_lan 2
lab_server
lab_nodes lan1 lan2
joined=$(date +%s)
L1=$(node_ip lan1)
L2=$(node_ip lan2)
wait_path lan1 lan2 "direct($L2:" "$joined" 15
wait_path lan2 lan1 "direct($L1:" "$joined" 15
pids=$(ip netns pids ln-lan1 | sort | tr '\n' ' ')

ns_exec lan1 ip addr del "$L1/24" dev eth0
ns_exec lan1 ip addr add "$NEW/24" dev eth0
moved=$(date +%s)
lab_log "lan1 moved from $L1 to $NEW"
wait_path lan2 lan1 "direct($NEW:" "$moved" "$LIMIT"
wait_path lan1 lan2 "direct($L2:" "$moved" "$LIMIT"
ping_peer lan1 lan2
ping_peer lan2 lan1
took=$(($(date +%s) - moved))
[ "$(ip netns pids ln-lan1 | sort | tr '\n' ' ')" = "$pids" ] || lab_fail "lan1's processes changed: $pids -> $(ip netns pids ln-lan1 | tr '\n' ' ')"
# What lan1 did about it: rebind, DERP redial, control stream reopened.
for want in "link change: " "connmgr: rebound UDP on port " "local address $L1 is gone; redialing" "reopening it"; do
	line=$(grep -m1 -F "$want" "$LAB_LOGS/lochnessd-lan1.log" || true)
	[ -n "$line" ] || { lab_dump lan1; lab_fail "lan1 did not log '$want'"; }
	lab_log "lan1: ${line#* lochnessd: }"
done
lab_log "roam ok ($took s after the move)"
