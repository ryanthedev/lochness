#!/usr/bin/env bash
# dns (plan 3 DW-5.1): MagicDNS on real TUNs. Each node has its own
# $(ns_etc <node>)/resolv.conf naming the lab's "internet" resolver
# (cmd/labdns in inet, which answers every A query with $UPSTREAM_A).
# lochnessd manages that file (no systemd-resolved in the lab), pointing
# it at the server's DNS address (read from the server's log, never a
# fixed address) with search domain lochness.internal. Then from lan1:
#   ping lan2 and ping lan2.lochness.internal resolve and reach lan2
#   a non-tailnet name resolves through the upstream (the original
#     resolv.conf's nameserver, which lochnessd forwards to)
#   a query sent straight to the service address is answered there
#   the service address is routed into the TUN; 100.100.100.100 is not
# and `lochness down` puts the original resolv.conf back and removes the
# route.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

UPSTREAM_A=198.51.100.77
SUFFIX=lochness.internal
topo_lan 2
for n in lan1 lan2; do
	printf 'nameserver %s\noptions timeout:2\n' "$INET_IP" >"$(ns_etc "$n")/resolv.conf"
done
ORIG=$(cat "$(ns_etc lan1)/resolv.conf")
ns_bg inet labdns.log "$LAB_BIN/labdns" -listen "$INET_IP:53" -a "$UPSTREAM_A" >/dev/null
wait_for_log labdns.log "labdns: listening on $INET_IP:53" 10
lab_server
SVC=$(sed -nE "s/.*MagicDNS at ([0-9.]+) for $SUFFIX.*/\1/p" "$LAB_LOGS/server.log" | head -n 1)
[[ $SVC =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || lab_fail "no MagicDNS address in server.log: $(cat "$LAB_LOGS/server.log")"
[ "$SVC" != 100.100.100.100 ] || lab_fail "the server chose 100.100.100.100"
lab_log "the server's MagicDNS address: $SVC"
lab_nodes lan1 lan2
meshed() { status_has lan1 '^peer: +lan2 ' && status_has lan2 '^peer: +lan1 '; }
LAB_ON_TIMEOUT="lab_dump lan1 lan2" lab_wait 10 "lan1 and lan2 to list each other" meshed

# The managed resolv.conf: lochnessd's header, the service address, the
# suffix searched first, the original's options kept.
managed() { ns_exec lan1 grep -qx "nameserver $SVC" /etc/resolv.conf; }
LAB_ON_TIMEOUT="lab_dump lan1" lab_wait 10 "lan1's resolv.conf to name $SVC" managed
conf=$(ns_exec lan1 cat /etc/resolv.conf)
grep -q '^# Added by lochnessd' <<<"$conf" || lab_fail "no lochnessd header in lan1's resolv.conf: $conf"
grep -qx "search $SUFFIX" <<<"$conf" || lab_fail "no search $SUFFIX in lan1's resolv.conf: $conf"
grep -qx 'options timeout:2' <<<"$conf" || lab_fail "the original options were dropped: $conf"
! grep -q "nameserver $INET_IP" <<<"$conf" || lab_fail "the original nameserver is still in lan1's resolv.conf: $conf"
lab_log "lan1's resolv.conf is managed: $(tr '\n' '|' <<<"$conf")"

# resolves <node> <name> <address>: ping's first line names the address
# the name resolved to (a ping that is not answered still resolves).
resolves() {
	local out
	out=$(ns_exec "$1" ping -4 -c 1 -W 2 "$2" 2>&1 || true)
	grep -qF "($3)" <<<"$out"
}
for name in lan2 "lan2.$SUFFIX" LAN2."$SUFFIX"; do
	LAB_ON_TIMEOUT="lab_dump lan1" lab_wait 10 "lan1 to resolve $name to ${IP4[lan2]}" resolves lan1 "$name" "${IP4[lan2]}"
	ns_exec lan1 ping -4 -c 1 -W 2 "$name" >/dev/null || lab_fail "lan1 cannot ping $name"
	lab_log "lan1: ping $name ok (${IP4[lan2]})"
done
resolves lan2 lan1 "${IP4[lan1]}" || lab_fail "lan2 cannot resolve lan1"
LAB_ON_TIMEOUT="lab_dump lan1" lab_wait 10 "lan1 to resolve example.test through the upstream" resolves lan1 example.test "$UPSTREAM_A"
lab_log "lan1: example.test -> $UPSTREAM_A through the upstream"
# Asked at the service address directly (busybox nslookup SERVER).
out=$(ns_exec lan1 nslookup "lan2.$SUFFIX" "$SVC" 2>&1) || lab_fail "nslookup at $SVC failed: $out"
grep -q "${IP4[lan2]}" <<<"$out" || lab_fail "nslookup at $SVC: $out"
lab_log "the resolver answers at $SVC"

# Routes: the service address into the TUN, 100.100.100.100 not.
routes=$(ns_exec lan1 ip -4 route show table 5270 dev "$TUN")
grep -q "^$SVC " <<<"$routes" || lab_fail "no route to $SVC on $TUN: $routes"
! grep -q '100\.100\.100\.100' <<<"$routes" || lab_fail "100.100.100.100 is routed into $TUN: $routes"
if ns_exec lan1 ip -4 route get 100.100.100.100 2>/dev/null | grep -q "dev $TUN"; then
	lab_fail "100.100.100.100 goes through $TUN: $(ns_exec lan1 ip -4 route get 100.100.100.100)"
fi
lab_log "$SVC is routed into $TUN, 100.100.100.100 is not"

# lochness down: the original resolv.conf comes back, the route goes.
cli lan1 down >/dev/null || lab_fail "lochness down on lan1"
restored() { [ "$(ns_exec lan1 cat /etc/resolv.conf)" = "$ORIG" ]; }
LAB_ON_TIMEOUT="lab_dump lan1" lab_wait 10 "lan1's original resolv.conf back" restored
if ns_exec lan1 ip -4 route show table 5270 dev "$TUN" 2>/dev/null | grep -q "^$SVC "; then
	lab_fail "the route to $SVC outlived lochness down"
fi
lab_log "lochness down restored lan1's resolv.conf and removed the route"
