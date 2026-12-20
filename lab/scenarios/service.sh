#!/usr/bin/env bash
# service (plan 3 DW-2.1): lochnessd on lan1 runs under a supervisor loop
# (the lab has no systemd; the loop restarts the daemon as Restart=always
# would) on a persistent TUN (`ip tuntap add`), so routes outlive a
# crashed daemon, as they do when the TUN name is still in use after a
# crash. lan1 meshes with lan2 and lan3, then lochnessd is killed with
# SIGKILL: its routes stay behind. While it is down, lan3 is deleted on
# the server, so the restarted daemon never hears of lan3 and only its
# OS-state journal (os-state-osrouter.json) can remove lan3's route. The
# supervisor restarts it; its start removes what the crashed run left
# and the node comes back with lan2's route only. A clean stop (SIGTERM)
# then leaves no route and no address on lochness0, and no journal.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh"
lab_begin

topo_lan 3
lab_server
lab_nodes lan2 lan3

N=lan1
LOG=lochnessd-$N.log
JOURNAL=$LAB_STATE/$N-state/os-state-osrouter.json
HOLD=$LAB_STATE/$N.hold     # while it exists, the supervisor does not restart lochnessd
STOP=$LAB_STATE/$N.stop     # the supervisor ends once lochnessd exits
PIDFILE=$LAB_STATE/$N.pid   # the current lochnessd's pid
ns_exec "$N" ip tuntap add dev "$TUN" mode tun || lab_fail "$N: ip tuntap add $TUN"

# The supervisor: start lochnessd, wait for it to exit, start it again,
# unless $STOP exists; while $HOLD exists it waits before the start.
cat >"$LAB_STATE/supervise.sh" <<EOF
#!/bin/sh
while [ ! -e "$STOP" ]; do
	if [ -e "$HOLD" ]; then sleep 0.1; continue; fi
	"$D" --tun="$TUN" --state "$LAB_STATE/$N-state" --socket "$(sock "$N")" &
	echo \$! >"$PIDFILE"
	wait \$!
	echo "supervise: lochnessd exited with \$?"
done
EOF
chmod +x "$LAB_STATE/supervise.sh"
ns_bg "$N" "$LOG" "$LAB_STATE/supervise.sh" >/dev/null
wait_for_log "$LOG" "lochnessd: listening on $(sock "$N")" 10
UP_OUT=$(cli "$N" up --server "$URL" --authkey-file "$LAB_STATE/authkey" --hostname "$N" 2>&1) || {
	lab_dump "$N"
	lab_fail "$N: lochness up failed: $UP_OUT"
}
IP4[$N]=$(cli "$N" ip -4)

# routes_on: lan1's routes on the TUN, one prefix a line.
routes_on() { ns_exec "$N" ip -4 route show table 5270 dev "$TUN" 2>/dev/null | awk '{print $1}'; }
has_route() { routes_on | grep -qxE "$1(/32)?"; }
lacks_route() { ! has_route "$1"; }
meshed() { status_has "$N" '^peer: +lan2 ' && status_has "$N" '^peer: +lan3 ' && has_route "${IP4[lan2]}" && has_route "${IP4[lan3]}"; }
LAB_ON_TIMEOUT="lab_dump $N" lab_wait 10 "$N to route to lan2 and lan3" meshed
ping_peer "$N" lan2 8
ping_peer "$N" lan3 8
grep -q "${IP4[lan3]}/32" "$JOURNAL" || lab_fail "the journal does not record lan3's route: $(cat "$JOURNAL")"
lab_log "$N routes $(routes_on | tr '\n' ' ')and journals them"

# Crash: SIGKILL with restarts held, so the leftovers can be seen.
touch "$HOLD"
pid=$(cat "$PIDFILE")
kill -KILL "$pid"
lab_wait 5 "lochnessd to die on SIGKILL" _lab_gone "$pid"
has_route "${IP4[lan3]}" || lab_fail "no route left behind after SIGKILL: the scenario would pass vacuously ($(routes_on | tr '\n' ' '))"
lab_log "after SIGKILL $N still routes $(routes_on | tr '\n' ' ')(persistent $TUN)"

# lan3 leaves while lan1 is down: only the journal knows its route now.
ID3=$(ns_exec inet "$SRV" nodes list --state "$LAB_STATE/server" | awk '$2 == "lan3" {print $1}')
[[ $ID3 =~ ^[0-9]+$ ]] || lab_fail "no node ID for lan3"
ns_exec inet "$SRV" nodes delete "$ID3" --state "$LAB_STATE/server" >/dev/null || lab_fail "nodes delete $ID3"

restarts=$(grep -c "lochnessd: listening on" "$LAB_LOGS/$LOG")
rm "$HOLD"
started() { [ "$(grep -c "lochnessd: listening on" "$LAB_LOGS/$LOG")" -gt "$restarts" ]; }
LAB_ON_TIMEOUT="lab_dump $N" lab_wait 10 "the supervisor to restart lochnessd" started
wait_for_log "$LOG" "osrouter: a previous run left [0-9]+ routes and addresses: [1-9][0-9]* removed" 10
back() { status_has "$N" '^peer: +lan2 ' && status_lacks "$N" '^peer: +lan3 ' && has_route "${IP4[lan2]}" && lacks_route "${IP4[lan3]}"; }
LAB_ON_TIMEOUT="lab_dump $N" lab_wait 15 "$N back with lan2's route and without lan3's" back
[ "$(cli "$N" ip -4)" = "${IP4[$N]}" ] || lab_fail "$N: address changed across the restart"
ping_peer "$N" lan2 8
lab_log "after the restart $N routes $(routes_on | tr '\n' ' ')($(grep -Eo 'a previous run left .*' "$LAB_LOGS/$LOG" | tail -1))"

# Clean stop: SIGTERM, no restart.
touch "$STOP"
pid=$(cat "$PIDFILE")
lab_stop "$pid" "lochnessd"
[ -z "$(routes_on)" ] || lab_fail "a clean stop left routes: $(routes_on | tr '\n' ' ')"
if ns_exec "$N" ip -4 addr show dev "$TUN" | grep -q inet; then
	lab_fail "a clean stop left an address: $(ns_exec "$N" ip -4 addr show dev "$TUN")"
fi
[ ! -e "$JOURNAL" ] || lab_fail "a clean stop left the journal: $(cat "$JOURNAL")"
lab_log "a clean stop left no route, no address and no journal on $TUN"
