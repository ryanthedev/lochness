#!/usr/bin/env bash
# smoke (DW-2.1): two LAN nodes and the internet namespace ping each other;
# each node gets its own /etc/netns resolv.conf.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
lab_begin

topo_lan 2

ping_ok() { # <from> <to-ip>
	ns_exec "$1" ping -c 1 -W 2 "$2" >/dev/null || lab_fail "$1 cannot ping $2"
	lab_log "$1 -> $2 ok"
}
ping_ok lan1 "$(node_ip lan2)"
ping_ok lan2 "$(node_ip lan1)"
ping_ok lan1 "$INET_IP"
ping_ok lan2 "$INET_IP2"
ping_ok inet "$(node_ip lan1)"
ping_ok inet "$(node_ip lan2)"

# Per-node /etc (later DNS scenarios give each node its own resolv.conf).
echo "nameserver 192.0.2.53" >"$(ns_etc lan1)/resolv.conf"
ns_exec lan1 grep -qx 'nameserver 192.0.2.53' /etc/resolv.conf || lab_fail "lan1 does not see its own resolv.conf"
if ns_exec lan2 grep -q 192.0.2.53 /etc/resolv.conf 2>/dev/null; then
	lab_fail "lan2 sees lan1's resolv.conf"
fi
lab_log "per-node resolv.conf ok"
