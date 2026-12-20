#!/usr/bin/env bash
# failover (plan 2 DW-6.3): lan1 and lan2 on the server's LAN reach a
# direct path. While lan1 pings lan2 over the overlay five times a second,
# an iptables rule in lan1's namespace drops all UDP between the two LAN
# addresses (the relay is TCP to the server and stays up): the direct path
# misses its heartbeat pongs and expires, both sides show derp(900) within
# 10 s, and the overlay pings stop for less than 10 s. Once the rule is
# removed both sides are direct again.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=10   # seconds from the drop to derp paths, and the longest ping gap
RECOVER=30 # seconds from the restore to direct paths again
INTERVAL=0.2
topo_lan 2
lab_server
lab_nodes lan1 lan2
joined=$(date +%s)
L1=$(node_ip lan1)
L2=$(node_ip lan2)
wait_path lan1 lan2 "direct($L2:" "$joined" 15
wait_path lan2 lan1 "direct($L1:" "$joined" 15

ns_bg lan1 overlay-ping.log ping -i "$INTERVAL" -W 1 "${IP4[lan2]}" >/dev/null
sleep 2
rules=(-p udp -s "$L1" -d "$L2" -j DROP)
back=(-p udp -s "$L2" -d "$L1" -j DROP)
ns_exec lan1 iptables -A OUTPUT "${rules[@]}" || lab_fail "iptables OUTPUT drop"
ns_exec lan1 iptables -A INPUT "${back[@]}" || lab_fail "iptables INPUT drop"
dropped=$(date +%s)
lab_log "UDP between $L1 and $L2 dropped"
wait_path lan1 lan2 "derp(900)" "$dropped" "$LIMIT"
wait_path lan2 lan1 "derp(900)" "$dropped" "$LIMIT"
sleep 3 # pings over the relay after the switch
ns_exec lan1 iptables -D OUTPUT "${rules[@]}"
ns_exec lan1 iptables -D INPUT "${back[@]}"
restored=$(date +%s)
lab_log "UDP restored"
wait_path lan1 lan2 "direct($L2:" "$restored" "$RECOVER"
wait_path lan2 lan1 "direct($L1:" "$restored" "$RECOVER"
sleep 1
pkill -f "ping -i $INTERVAL" || true

# The longest run of missing replies, from the sequence number of each
# reply (busybox ping prints seq=, iputils icmp_seq=).
gap=$(awk -v iv="$INTERVAL" -F' seq=|icmp_seq=' 'NF > 1 { split($2, f, " "); s = f[1] + 0; if (last != "" && s - last > max) max = s - last; last = s }
	END { printf "%.1f", (max - 1) * iv }' "$LAB_LOGS/overlay-ping.log")
replies=$(grep -Ec '(icmp_)?seq=' "$LAB_LOGS/overlay-ping.log" || true)
[ "$replies" -gt 0 ] || { cat "$LAB_LOGS/overlay-ping.log" >&2; lab_fail "no overlay ping replies at all"; }
awk -v g="$gap" -v l="$LIMIT" 'BEGIN { exit !(g < l) }' || {
	cat "$LAB_LOGS/overlay-ping.log" >&2
	lab_fail "overlay pings stopped for $gap s (limit $LIMIT s)"
}
ping_peer lan1 lan2
ping_peer lan2 lan1
lab_log "failover ok (longest overlay ping gap $gap s over $replies replies)"
