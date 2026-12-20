#!/usr/bin/env bash
# static-mesh (DW-3.4): three LAN nodes run lochnessd on a real TUN from
# static peer files and ping each other's overlay addresses; the Linux
# router's addresses and routes are checked on each TUN.
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
# shellcheck source=lab/lib/node.sh
. "$LAB_DIR/lib/node.sh" # for ping_peer and lab_dump; no server here
lab_begin

N=3
PORT=41641 # the nodes' WireGuard port (node.sh's PORT is the server's)
topo_lan "$N"

overlay() { echo "100.64.0.$1"; }

declare -a KEY DPID
for n in $(seq 1 "$N"); do
	KEY[n]=$(ns_exec "lan$n" "$D" --state "$LAB_STATE/lan$n-state" --print-node-key) ||
		lab_fail "lan$n: --print-node-key failed"
	[[ ${KEY[n]} =~ ^nodekey:[0-9a-f]{64}$ ]] || lab_fail "lan$n: bad node key '${KEY[n]}'"
done

for n in $(seq 1 "$N"); do
	peers=
	for m in $(seq 1 "$N"); do
		[ "$m" = "$n" ] && continue
		peers+="{\"node_key\":\"${KEY[m]}\",\"allowed_ips\":[\"$(overlay "$m")/32\"],\"endpoints\":[\"$(node_ip "lan$m"):$PORT\"]},"
	done
	printf '{"addresses":["%s/32"],"listen_port":%d,"peers":[%s]}\n' \
		"$(overlay "$n")" "$PORT" "${peers%,}" >"$LAB_STATE/lan$n.json"
	DPID[n]=$(ns_bg "lan$n" "lochnessd-lan$n.log" "$D" --tun="$TUN" --state "$LAB_STATE/lan$n-state" \
		--static-peers="$LAB_STATE/lan$n.json")
done
for n in $(seq 1 "$N"); do
	wait_for_log "lochnessd-lan$n.log" "lochnessd: up: ${KEY[n]}, UDP port $PORT" 10
done

# The router put the address on the TUN and a route per peer through it.
for n in $(seq 1 "$N"); do
	ns_exec "lan$n" ip -4 addr show dev "$TUN" | grep -q "inet $(overlay "$n")/32" ||
		lab_fail "lan$n: $TUN lacks $(overlay "$n")/32"
	ns_exec "lan$n" ip link show dev "$TUN" | grep -q "state UNKNOWN\|state UP\|,UP" ||
		lab_fail "lan$n: $TUN is not up"
	for m in $(seq 1 "$N"); do
		[ "$m" = "$n" ] && continue
		ns_exec "lan$n" ip route show table 5270 dev "$TUN" | grep -q "^$(overlay "$m") " ||
			lab_fail "lan$n: no route to $(overlay "$m") via $TUN"
	done
	lab_log "lan$n: $TUN has $(overlay "$n")/32 and $((N - 1)) peer routes"
done

# v1 runs one lochnessd per host (plan 3 row 193). A second daemon in
# lan1's namespace (lan1's host lock, $(ns_host_lock lan1), as the running
# one) is refused before it touches the TUN, rule or table 5270, naming
# the running daemon's pid: asking for the same TUN name, or another TUN
# name and state dir, in static or daemon mode.
refused_second() { # <what> <lochnessd args>...
	local what=$1 out
	shift
	if out=$(ns_exec lan1 "$D" "$@" 2>&1); then
		lab_fail "lan1: a second lochnessd ($what) started"
	fi
	echo "$out" | grep -qF "another lochnessd (pid ${DPID[1]}) is running on this host (lock $(ns_host_lock lan1))" ||
		lab_fail "lan1: second lochnessd ($what): unexpected error: $out"
	lab_log "lan1: second lochnessd ($what) refused: $out"
}
refused_second "same TUN $TUN" --tun="$TUN" --state "$LAB_STATE/lan1-dup-state" --static-peers="$LAB_STATE/lan1.json"
refused_second "TUN lnx1, own state" --tun=lnx1 --state "$LAB_STATE/lan1-dup2-state" --static-peers="$LAB_STATE/lan1.json"
refused_second "daemon mode, TUN lnx1, own state" --tun=lnx1 --state "$LAB_STATE/lan1-dup3-state" --socket "$LAB_STATE/lan1-dup3.sock"
ns_exec lan1 ip link show dev lnx1 >/dev/null 2>&1 && lab_fail "lan1: a refused lochnessd made TUN lnx1"
# The running daemon kept its rule and table: its routes are all there.
ns_exec lan1 ip rule show | grep -q "lookup 5270" || lab_fail "lan1: the rule to table 5270 went with a refused daemon"
for m in 2 3; do
	ns_exec lan1 ip route show table 5270 dev "$TUN" | grep -q "^$(overlay "$m") " ||
		lab_fail "lan1: the route to $(overlay "$m") went with a refused daemon"
done

# Every pair pings over the overlay. The first packet waits for the
# WireGuard handshake, so allow a few tries.
for n in $(seq 1 "$N"); do
	for m in $(seq 1 "$N"); do
		[ "$m" = "$n" ] || ping_peer "lan$n" "lan$m" 5 "$(overlay "$m")"
	done
done

# The nodes have no route to 100.64.0.0/10 except the TUN routes, so the
# pings crossed WireGuard. No daemon logged an error on the way (a stats
# line's +UDPSendErrors and the like are not error lines: see log_errors).
for n in $(seq 1 "$N"); do
	errs=$(log_errors "lochnessd-lan$n.log")
	if [ -n "$errs" ]; then
		cat "$LAB_LOGS/lochnessd-lan$n.log" >&2
		lab_fail "lan$n: lochnessd logged errors: $errs"
	fi
done
