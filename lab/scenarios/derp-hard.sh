#!/usr/bin/env bash
# derp-hard (plan 2 DW-4.1): nodes a and b, each behind its own hard NAT
# (EDM; their advertised endpoints are private 10.0.x.2 addresses no
# packet can reach), join lochness-server in the internet namespace. Their
# only path is the server's embedded DERP relay over TCP: they ping each
# other over the overlay, and `lochness status` shows the peer's path as
# derp(900) (the default --derp-region-id). lab/scenarios/derp-blocked.sh
# runs the same checks with one node UDP-blocked (DERP_TOPO=blocked).
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=20 # seconds for both nodes to show the peer on derp and ping
case ${DERP_TOPO:-hard} in
hard)
	topo_nat hard a b
	NODES=(a b)
	;;
blocked)
	topo_nat blocked a # every UDP packet from a is dropped by its router
	topo_lan 1         # lan1, public: its UDP to a's private address goes nowhere
	NODES=(a lan1)
	;;
*) lab_fail "unknown DERP_TOPO '$DERP_TOPO'" ;;
esac

lab_server
for n in "${NODES[@]}"; do lab_join "$n"; done
joined=$(date +%s)

# Each node connects to the relay and reports region 900 as its home.
for n in "${NODES[@]}"; do
	wait_for_log "lochnessd-$n.log" "derp region 900 \(900a\): connected" 10
	wait_for_log "lochnessd-$n.log" "home DERP region 900 reported" 10
done

# peer_line <node>: the node's only peer line, once it has one.
peer_line() { cli "$1" status | awk '/^peer:/'; }
for n in "${NODES[@]}"; do IP4[$n]=$(cli "$n" ip -4); done
ping_peer "${NODES[0]}" "${NODES[1]}"
ping_peer "${NODES[1]}" "${NODES[0]}"

# The path column (the field before the endpoint) is derp(900) on both.
for n in "${NODES[@]}"; do
	line=$(peer_line "$n")
	path=$(awk '{print $(NF-1)}' <<<"$line")
	[ "$path" = "derp(900)" ] || lab_fail "$n: peer path '$path', want derp(900): $line"
	lab_log "$n: $line"
done
took=$(($(date +%s) - joined))
[ "$took" -le "$LIMIT" ] || lab_fail "pings and derp paths took $took s, want within $LIMIT s"
# The JSON status carries the same path.
grep -q '"kind": "derp"' <<<"$(cli "${NODES[0]}" status --json)" || lab_fail "JSON status lacks the derp path"
lab_log "derp-${DERP_TOPO:-hard} ok ($took s after the last join)"
