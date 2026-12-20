#!/usr/bin/env bash
# link-dns (plan 7 Phase 5): names and relay-only across a link. Two
# independent lochness-servers in inet (A region 900, B region 901),
# linked with `link add-static` as in link-direct; lan1 joins A, lan2
# joins B, both on the public LAN (topo_lan), where they could go
# direct. A's link to B is relay-only (set before anything crosses), so
# A sends lan1 without endpoints and gives lan1 lan2.b without any.
# Each node's resolv.conf names the lab's "internet" resolver (labdns,
# as in dns.sh) with `options ndots:2`; lochnessd points it at its own
# server's MagicDNS address, keeping the option. Checks:
#   - lan1 resolves lan2.b.lochness.internal to lan2's IPv6 overlay
#     address and pings it; lan2 resolves lan1.a.lochness.internal and
#     pings it; the short forms lan2.b and lan1.a resolve too (the
#     resolver searches the suffix first for names with fewer dots than
#     ndots: musl does not search a dotted name otherwise)
#   - no A record: an IPv4 ping of lan2.b.lochness.internal does not
#     resolve (imports are IPv6 only)
#   - relay-only: lan1's status lists lan2.b with no endpoints, B's
#     link list shows A's node imported, and both paths stay on the
#     relays (lan1: derp(900), lan2: derp(901)) although UDP between
#     them is open; A's link list shows the relay-only option
#   - relay-only against a hostile peer (plan 7 final review 1): B's
#     admin registers a node of its own (the e2e test binary's
#     TestLabForgeCallMeMaybe, run in inet, holding its disco key) and
#     sends lan1, over a raw link relay connection holding B's server
#     key, sealed CallMeMaybes naming an address in inet for FORGE_SECS:
#     A's relay drops them (disco never crosses a relay-only link), so
#     lan1 sends that address nothing, and A's stats line shows the
#     dropped disco (derp.LinkDisco)
#   - with no disco across the link at all, the unmodified nodes still
#     ping both ways on the relays, and again after IDLE s idle, the
#     paths still derp
#   - the control: relay-only off, the pair finds its direct path on the
#     LAN within LIMIT s, and the same forgery now makes lan1 ping the
#     named address (so the forgery is one a node acts on).
# Unmodified node binaries; only the servers know about links.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

LIMIT=30 # seconds from the link to the names, pings and derp paths
SUFFIX=lochness.internal
UPSTREAM_A=198.51.100.77
topo_lan 2
for n in lan1 lan2; do
	printf 'nameserver %s\noptions timeout:2 ndots:2\n' "$INET_IP" >"$(ns_etc "$n")/resolv.conf"
done
ns_bg inet labdns.log "$LAB_BIN/labdns" -listen "$INET_IP:53" -a "$UPSTREAM_A" >/dev/null
wait_for_log labdns.log "labdns: listening on $INET_IP:53" 10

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
	ns_exec inet "$SRV" link list --state "$SA" >&2 || true
	ns_exec inet "$SRV" link list --state "$SB" >&2 || true
	for n in lan1 lan2; do echo "--- $n resolv.conf" >&2; ns_exec "$n" cat /etc/resolv.conf >&2 || true; done
	lab_dump lan1 lan2
}
LAB_ON_TIMEOUT=dump_all
URL=http://$INET_IP:$PORT
lab_join lan1 "$LAB_STATE/authA"
URL=http://$INET_IP2:$PORT
lab_join lan2 "$LAB_STATE/authB"
declare -A IP6
for n in lan1 lan2; do IP6[$n]=$(cli "$n" ip -6); done
lab_log "lan1 (A) ${IP6[lan1]}; lan2 (B) ${IP6[lan2]}"

link_up() { # <state> <name> <peer key> <peer url> <peer prefix> [relay-only]
	local st=$1 name=$2
	ns_exec inet "$SRV" nodes set-tags --state "$st" 1 tag:shared >/dev/null
	ns_exec inet "$SRV" link add-static --state "$st" "$name" --peer-key "$3" --url "$4" --prefix "$5"
	if [ "${6:-}" = relay-only ]; then ns_exec inet "$SRV" link relay-only --state "$st" "$name" on; fi
	ns_exec inet "$SRV" link export --state "$st" "$name" tag:shared
	ns_exec inet "$SRV" link allow --state "$st" "$name" --src "link:$name" --dst tag:shared --proto icmp
	ns_exec inet "$SRV" link allow --state "$st" "$name" --src tag:shared --dst "link:$name"
}
link_up "$SA" b "$KB" "http://$INET_IP2:$PORT" "$PB" relay-only
link_up "$SB" a "$KA" "http://$INET_IP:$PORT" "$PA"
linked=$(date +%s)
wait_for_log serverA.log "link b: connected to http://$INET_IP2:$PORT: 1 imported" 15
wait_for_log serverB.log "link a: connected to http://$INET_IP:$PORT: 1 imported" 15
ns_exec inet "$SRV" link list --state "$SA" | grep -Eq "^b +active .* relay-only *$" || lab_fail "A's link list does not show b relay-only"
lab_wait 15 "lan1 to list lan2.b" status_has lan1 '^peer: +lan2\.b '
lab_wait 15 "lan2 to list lan1.a" status_has lan2 '^peer: +lan1\.a '

# resolves6 <node> <name> <address>: an IPv6 ping's first line names the
# address the name resolved to (busybox: "PING name (addr): ...").
resolves6() {
	local out
	out=$(ns_exec "$1" ping -6 -c 1 -W 2 "$2" 2>&1 || true)
	grep -qF "($3)" <<<"$out"
}
for pair in "lan1 lan2 b" "lan2 lan1 a"; do
	read -r from to link <<<"$pair"
	for name in "$to.$link.$SUFFIX" "$to.$link"; do
		lab_wait 15 "$from to resolve $name to ${IP6[$to]}" resolves6 "$from" "$name" "${IP6[$to]}"
		lab_wait 15 "$from to ping $name" ns_exec "$from" ping -6 -c 1 -W 2 "$name"
		lab_log "$from: ping $name ok (${IP6[$to]})"
	done
done
out=$(ns_exec lan1 ping -4 -c 1 -W 2 "lan2.b.$SUFFIX" 2>&1 || true)
if grep -q "PING lan2.b" <<<"$out"; then lab_fail "lan2.b.$SUFFIX resolved over IPv4: $out"; fi
lab_log "lan1: no A record for lan2.b.$SUFFIX ($(head -n 1 <<<"$out"))"

# Relay-only: no endpoints for lan2.b at lan1 (status prints them in its
# peer line when there are any) and none for lan1 in what B imported;
# the paths stay on the relays although the LAN is open.
wait_path lan1 lan2.b "derp(900)" "$linked" "$LIMIT"
wait_path lan2 lan1.a "derp(901)" "$linked" "$LIMIT"
ns_exec lan1 ping -6 -c 20 -i 0.2 -q "${IP6[lan2]}" | tail -1 | while read -r l; do lab_log "lan1 -> lan2: $l"; done
for n in lan1 lan2; do lab_log "$n: $(cli "$n" status | awk '/^peer:/')"; done
eps=$(cli lan1 status --json | tr -d ' \n' | grep -o '"name":"lan2.b"[^}]*' || true)
[ -n "$eps" ] || lab_fail "no lan2.b in lan1's status"
if grep -q '"endpoints"' <<<"$eps"; then lab_fail "lan1 has endpoints for lan2.b on a relay-only link: $eps"; fi
eps=$(cli lan2 status --json | tr -d ' \n' | grep -o '"name":"lan1.a"[^}]*' || true)
[ -n "$eps" ] || lab_fail "no lan1.a in lan2's status"
if grep -q '"endpoints"' <<<"$eps"; then lab_fail "lan2 has endpoints for lan1.a (A sent some on a relay-only link): $eps"; fi
# Still on the relays after HOLD s of traffic (the control below goes
# direct within 2 s on the same LAN).
HOLD=20
for _ in $(seq 1 "$HOLD"); do
	ns_exec lan1 ping -6 -c 1 -W 1 "${IP6[lan2]}" >/dev/null || true
	for pair in "lan1 lan2.b derp(900)" "lan2 lan1.a derp(901)"; do
		read -r n o want <<<"$pair"
		p=$(peer_path "$n" "$o") || p=
		[ "$p" = "$want" ] || lab_fail "$n's path to $o is '$p' on a relay-only link, want $want"
	done
	sleep 1
done
lab_log "both paths on the relays after $HOLD s of pings"

# The hostile peer: B's admin with a modified node of its own.
FORGE_DIR=$LAB_STATE/forge
FORGE_SECS=15
ATTACKER=$INET_IP:41666
E2E=$LAB_TESTBIN/github.com-ryanthedev-lochness-internal-e2e.test
[ -x "$E2E" ] || lab_fail "missing $E2E"
mkdir -p "$FORGE_DIR"
ns_bg inet forge.log env LOCHNESS_LAB_FORGE=1 GOCOVERDIR="$FORGE_DIR" LAB_FORGE_URL="http://$INET_IP2:$PORT" \
	LAB_FORGE_SERVER_KEY_FILE="$SB/server.key" LAB_FORGE_AUTHKEY_FILE="$LAB_STATE/authB" LAB_FORGE_PEER_URL="http://$INET_IP:$PORT" \
	LAB_FORGE_PEER_KEY="$KA" LAB_FORGE_TARGET=lan1.a LAB_FORGE_ATTACKER="$ATTACKER" LAB_FORGE_DIR="$FORGE_DIR" \
	LAB_FORGE_ROUNDS=2 LAB_FORGE_SECS=$FORGE_SECS "$E2E" -test.run '^TestLabForgeCallMeMaybe$' -test.v -test.timeout 15m >/dev/null
wait_for_log forge.log "forge: registered as node 2" 15
ns_exec inet "$SRV" nodes set-tags --state "$SB" 2 tag:shared >/dev/null
wait_for_log forge.log "forge: target lan1.a found" 30
lab_wait 15 "lan1 to list forger.b" status_has lan1 '^peer: +forger\.b '
# forge_round <n>: starts round n and prints the probes lan1 sent.
forge_round() {
	local line
	touch "$FORGE_DIR/round$1"
	wait_for_log forge.log "forge: round $1 sent [0-9]+ probes [0-9]+" $((FORGE_SECS + 20))
	line=$(grep -Eo "forge: round $1 sent [0-9]+ probes [0-9]+" "$LAB_LOGS/forge.log")
	lab_log "$line" >&2
	awk '{print $NF}' <<<"$line"
}
probes=$(forge_round 1)
[ "$probes" = 0 ] || lab_fail "lan1 sent $probes UDP probes to the forged CallMeMaybe's $ATTACKER on a relay-only link"
for pair in "lan1 lan2.b derp(900)" "lan2 lan1.a derp(901)"; do
	read -r n o want <<<"$pair"
	p=$(peer_path "$n" "$o") || p=
	[ "$p" = "$want" ] || lab_fail "$n's path to $o is '$p' after the forgery, want $want"
done
ns_exec lan1 ping -6 -c 3 -W 2 "${IP6[lan2]}" >/dev/null || lab_fail "lan1 cannot ping lan2 after the forgery"
ns_exec lan2 ping -6 -c 3 -W 2 "${IP6[lan1]}" >/dev/null || lab_fail "lan2 cannot ping lan1 after the forgery"
lab_log "the forgery made lan1 send nothing; both still ping on the relays"

# Idle with no disco across the link (130 s, past the idle-sleep time),
# then the first pings get through, still on the relays. Meanwhile A's stats line (every
# 60 s, started by the forger's refused marker frame) shows the disco
# its relay dropped.
IDLE=130
sleep "$IDLE"
for n in lan1 lan2; do lab_log "$n after ${IDLE} s idle: $(cli "$n" status | awk '/^peer:/')"; done
lab_wait 10 "lan1 to ping lan2 after ${IDLE} s idle" ns_exec lan1 ping -6 -c 1 -W 2 "${IP6[lan2]}"
lab_wait 10 "lan2 to ping lan1 after ${IDLE} s idle" ns_exec lan2 ping -6 -c 1 -W 2 "${IP6[lan1]}"
for pair in "lan1 lan2.b derp(900)" "lan2 lan1.a derp(901)"; do
	read -r n o want <<<"$pair"
	p=$(peer_path "$n" "$o") || p=
	[ "$p" = "$want" ] || lab_fail "$n's path to $o is '$p' after ${IDLE} s idle, want $want"
done
lab_log "after ${IDLE} s idle both ping again on the relays"
stats=$(grep -m 1 -Eo 'stats: .*\+derp\.LinkDisco=[0-9]+.*' "$LAB_LOGS/serverA.log") ||
	lab_fail "no stats line on A shows derp.LinkDisco (the disco its relay dropped)"
lab_log "A: $(grep -Eo '\+derp\.Link(Out)?Disco=[0-9]+' <<<"$stats" | tr '\n' ' ')"

# The control: relay-only off, the same pair finds its direct path on the
# open LAN (so the relay paths above were relay-only's doing).
ns_exec inet "$SRV" link relay-only --state "$SA" b off
off=$(date +%s)
ns_exec lan1 ping -6 -c 3 -W 2 "${IP6[lan2]}" >/dev/null || true
wait_path lan1 lan2.b "direct(" "$off" "$LIMIT"
wait_path lan2 lan1.a "direct(" "$off" "$LIMIT"
# The same forgery, the link no longer relay-only: lan1 pings the address.
probes=$(forge_round 2)
[ "$probes" -gt 0 ] || lab_fail "the forged CallMeMaybe made lan1 send nothing with relay-only off: the forgery proves nothing"
grep -h "linkapi\|link [ab]:" "$LAB_LOGS/serverA.log" "$LAB_LOGS/serverB.log" || true
lab_log "link-dns ok ($(($(date +%s) - linked)) s after the link)"
