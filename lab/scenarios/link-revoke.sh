#!/usr/bin/env bash
# link-revoke (plan 7 Phase 2): two independent lochness-servers in inet,
# A on $INET_IP and B on $INET_IP2, lan1 joined to A and lan2 to B, all on
# the public LAN (topo_lan: a direct path, no relay between networks).
# The link is made with the real CLI against the running servers:
#   - A: `link invite b --url http://$INET_IP:$PORT` prints a code
#   - B: `link accept CODE --name a --url http://$INET_IP2:$PORT
#     --confirm KA` (A's key, as A's admin would send it): active on B,
#     pending on A, where `link list` shows B's key and nothing crosses
#   - A: `link confirm b KB` makes it active
# Each side exports tag:shared and allows ICMP from the link. Checks:
#   - lan1 and lan2 ping each other's IPv6 overlay address
#   - `link remove b` on A while lan1 pings lan2 every 0.2 s: the last
#     reply comes within 3 s of the command, both netmaps drop the peer,
#     B logs the unlink, and a later ping fails.
# Unmodified node binaries; only the servers know about links.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

topo_lan 2

SA=$LAB_STATE/srvA
SB=$LAB_STATE/srvB
URLA=http://$INET_IP:$PORT
URLB=http://$INET_IP2:$PORT
srv_init() { # <state> <authfile>
	ns_exec inet "$SRV" init --state "$1" >/dev/null || lab_fail "init $1"
	ns_exec inet "$SRV" preauthkey create --reusable --state "$1" >"$2" || lab_fail "preauthkey $1"
	chmod 600 "$2"
}
srv_init "$SA" "$LAB_STATE/authA"
srv_init "$SB" "$LAB_STATE/authB"
KA=$(ns_exec inet "$SRV" key --state "$SA")
KB=$(ns_exec inet "$SRV" key --state "$SB")

ns_bg inet serverA.log "$SRV" serve --state "$SA" --listen "$INET_IP:$PORT" >/dev/null
ns_bg inet serverB.log "$SRV" serve --state "$SB" --listen "$INET_IP2:$PORT" --derp-region-id 901 >/dev/null
wait_for_log serverA.log "serving on $INET_IP:$PORT, server key $KA" 10
wait_for_log serverB.log "serving on $INET_IP2:$PORT, server key $KB" 10

dump_all() {
	for f in serverA.log serverB.log; do echo "--- $f" >&2; cat "$LAB_LOGS/$f" >&2 || true; done
	ns_exec inet "$SRV" link list --state "$SA" >&2 || true
	ns_exec inet "$SRV" link list --state "$SB" >&2 || true
	lab_dump lan1 lan2
}
LAB_ON_TIMEOUT=dump_all
URL=$URLA
lab_join lan1 "$LAB_STATE/authA"
URL=$URLB
lab_join lan2 "$LAB_STATE/authB"
declare -A IP6
for n in lan1 lan2; do IP6[$n]=$(cli "$n" ip -6); done
lab_log "lan1 (A) ${IP6[lan1]}; lan2 (B) ${IP6[lan2]}"
ns_exec inet "$SRV" nodes set-tags --state "$SA" 1 tag:shared >/dev/null
ns_exec inet "$SRV" nodes set-tags --state "$SB" 1 tag:shared >/dev/null

# The invite, accepted on B with A's key confirmed in one step.
INVITE=$(ns_exec inet "$SRV" link invite --state "$SA" b --url "$URLA")
lab_log "A: link invite:"
echo "$INVITE"
CODE=$(grep -Eo 'lnk1-[a-z2-7]+' <<<"$INVITE") || lab_fail "link invite printed no code"
ns_exec inet "$SRV" link accept --state "$SB" "$CODE" --name a --url "$URLB" --confirm "$KA"
for st in "$SA b" "$SB a"; do
	read -r s name <<<"$st"
	ns_exec inet "$SRV" link export --state "$s" "$name" tag:shared
	ns_exec inet "$SRV" link allow --state "$s" "$name" --src "link:$name" --dst tag:shared --proto icmp
	ns_exec inet "$SRV" link allow --state "$s" "$name" --src tag:shared --dst "link:$name"
done
# Pending on A: B's key is listed there, and nothing crosses.
ns_exec inet "$SRV" link list --state "$SA" | grep -Eq "^b +pending .* $KB " || lab_fail "A does not list b as pending with B's key"
sleep 3
status_lacks lan1 '^peer: +lan2\.b ' || lab_fail "lan1 sees lan2 while A's link is pending"
status_lacks lan2 '^peer: +lan1\.a ' || lab_fail "lan2 sees lan1 while A's link is pending"
ns_exec inet "$SRV" link confirm --state "$SA" b "$KB"
wait_for_log serverA.log "link b: connected to $URLB: 1 imported" 15
wait_for_log serverB.log "link a: connected to $URLA: 1 imported" 15
ns_exec inet "$SRV" link list --state "$SA" | grep -Eq "^b +active " || lab_fail "A's link is not active after confirm"

lab_wait 15 "lan1 to list lan2.b" status_has lan1 '^peer: +lan2\.b '
lab_wait 15 "lan2 to list lan1.a" status_has lan2 '^peer: +lan1\.a '
ping_peer lan1 lan2 15 "${IP6[lan2]}"
ping_peer lan2 lan1 15 "${IP6[lan1]}"

# Revocation: lan1 pings lan2 every 0.2 s while A removes the link; the
# replies are counted every 0.1 s (BusyBox ping has no timestamps), so the
# last reply is known to 0.1 s.
replies() { grep -c 'bytes from' "$LAB_LOGS/ping-revoke.log" || true; }
PING=$(ns_bg lan1 ping-revoke.log ping -i 0.2 -W 1 "${IP6[lan2]}")
wait_for_log ping-revoke.log 'bytes from' 5
REMOVED=$EPOCHREALTIME
LAST=$REMOVED
ns_exec inet "$SRV" link remove --state "$SA" b
n=$(replies)
END=$(awk -v r="$REMOVED" 'BEGIN { printf "%.1f", r + 8 }')
while awk -v now="$EPOCHREALTIME" -v e="$END" 'BEGIN { exit !(now < e) }'; do
	if [ "$(replies)" -gt "$n" ]; then
		n=$(replies)
		LAST=$EPOCHREALTIME
	fi
	sleep 0.1
done
kill "$PING" 2>/dev/null || true
STOP=$(awk -v l="$LAST" -v r="$REMOVED" 'BEGIN { printf "%.2f", l - r }')
lab_log "last reply ${STOP} s after link remove ($n replies in all)"
awk -v s="$STOP" 'BEGIN { exit !(s <= 3) }' || lab_fail "pings went on ${STOP} s after link remove (want at most 3 s)"
lab_wait 10 "lan1 to drop lan2.b" status_lacks lan1 '^peer: +lan2\.b '
lab_wait 10 "lan2 to drop lan1.a" status_lacks lan2 '^peer: +lan1\.a '
if ns_exec lan1 ping -c 2 -W 1 "${IP6[lan2]}" >/dev/null 2>&1; then lab_fail "lan1 still reaches lan2 after link remove"; fi
wait_for_log serverB.log "link a: the peer removed the link" 10
grep -h "linkapi\|link [ab]:" "$LAB_LOGS/serverA.log" "$LAB_LOGS/serverB.log" || true
lab_log "link-revoke ok (pings stopped ${STOP} s after link remove)"
