#!/usr/bin/env bash
# natclass (DW-2.2): labnat proves each NAT kind behaves as labelled.
#   easy     EIM, mapped to the router's WAN address
#   hard     EDM, mapped to the router's WAN address
#   blocked  no STUN reply (labnat exit 3) while the easy node, asking the
#            same responders in the same run, gets one; TCP 443 to inet works
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
lab_begin

topo_nat easy easy1
topo_nat hard hard1
topo_nat blocked block1

# One responder per internet IP, each bound to that IP, so every reply
# leaves from the address its request went to.
ns_bg inet stun1.log "$LAB_BIN/labstun" -listen "$INET_IP:3478" >/dev/null
ns_bg inet stun2.log "$LAB_BIN/labstun" -listen "$INET_IP2:3478" >/dev/null
wait_for_log stun1.log 'listening on'
wait_for_log stun2.log 'listening on'

# classify <node> <want>: labnat's verdict must be <want>, and both mappings
# must carry the router's WAN address (so plain forwarding cannot pass).
classify() {
	local node=$1 want=$2 got wan
	wan=$(gw_wan_ip "$node")
	got=$(ns_exec "$node" "$LAB_BIN/labnat" "$INET_IP:3478" "$INET_IP2:3478" 2>"$LAB_LOGS/labnat-$node.log") ||
		{ cat "$LAB_LOGS/labnat-$node.log" >&2; lab_fail "labnat failed on $node"; }
	cat "$LAB_LOGS/labnat-$node.log"
	[ "$got" = "$want" ] || lab_fail "$node: labnat says $got, want $want"
	[ "$(grep -c " mapped $wan:" "$LAB_LOGS/labnat-$node.log")" = 2 ] ||
		lab_fail "$node: mappings are not on its router's WAN address $wan"
	lab_log "$node: $got via $wan ok"
}
classify easy1 EIM
classify hard1 EDM

rc=0
ns_exec block1 "$LAB_BIN/labnat" -timeout 500ms -tries 2 "$INET_IP:3478" "$INET_IP2:3478" \
	>"$LAB_LOGS/labnat-block1.out" 2>"$LAB_LOGS/labnat-block1.log" || rc=$?
cat "$LAB_LOGS/labnat-block1.log"
[ "$rc" = 3 ] || lab_fail "block1: labnat exit $rc, want 3 (no STUN reply)"
[ ! -s "$LAB_LOGS/labnat-block1.out" ] || lab_fail "block1: labnat classified a blocked node"
lab_log "block1: UDP blocked ok"
classify easy1 EIM # positive control: the responders still answer

ns_bg inet tcp443.log sh -c "echo lochness-tcp-ok | nc -l -p 443 -s $INET_IP" >/dev/null
# tcp443_answer: block1 got an answer (sets got); the listener may not be up yet.
tcp443_answer() {
	got=$(ns_exec block1 nc -w 3 "$INET_IP" 443 </dev/null 2>/dev/null || true)
	[ -n "$got" ]
}
lab_wait 5 "block1's TCP 443 connection to inet to answer" tcp443_answer
[ "$got" = lochness-tcp-ok ] || lab_fail "block1: TCP 443 to inet failed (got '$got')"
lab_log "block1: TCP 443 ok"
