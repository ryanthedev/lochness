# shellcheck shell=bash
# lab/lib/topo.sh: network-namespace topologies for lab scenarios. Sourced
# by every lab/scenarios/*.sh (bash, as root, inside the lab container or on
# a Linux host in direct mode).
#
# Names. Every function takes logical names; the namespace behind name X is
# "ln-X", so cleanup can never touch a namespace the lab did not make:
#   inet          the "internet": bridge br0 with $INET_IP and $INET_IP2
#   <node>        a node (lowercase letter, then up to 11 letters or digits)
#   gw-<node>     the NAT router in front of <node> (topo_nat only)
# ns_exec runs a command in one of them; files under $(ns_etc <name>)
# (e.g. resolv.conf) replace /etc/<file> for commands run there.
#
# Addressing (all IPv4; node index i counts up from 1 per scenario):
#   inet br0        203.0.113.1/24 and 203.0.113.2/24
#   LAN node        203.0.113.(100+i)/24 on br0, no NAT      (topo_lan)
#   gw-<node> wan   203.0.113.(10+i)/24 on br0               (topo_nat)
#   gw-<node> lan   10.0.i.1/24; <node> eth0 10.0.i.2/24, default via gw
#
# NAT kinds (topo_nat):
#   easy     MASQUERADE: Linux keeps the source port, so the mapping is
#            endpoint-independent (EIM)
#   (every kind also drops unsolicited UDP to the router itself, as a
#   home router's firewall does; see topo_nat)
#   hard     MASQUERADE --random-fully: a new random port per destination,
#            endpoint-dependent mapping (EDM)
#   blocked  easy NAT plus a FORWARD drop of all UDP from the node; TCP works

INET_IP=203.0.113.1
INET_IP2=203.0.113.2
LAB_STATE=${LAB_STATE:-/run/lochness-lab} # per-scenario state: index, addresses, logs
LAB_LOGS=$LAB_STATE/logs

# Scenarios run with `set -euo pipefail`; these helpers keep to that.

lab_fail() {
	echo "FAIL: $*" >&2
	exit 1
}

lab_log() { echo "lab: $*"; }

# topo_reset removes every ln-* namespace (killing what runs inside), every
# /etc/netns/ln-* directory and the scenario state, then starts empty state.
# Scenarios call it first (via lab_begin), so leftovers of a crashed or
# LAB_KEEP=1 run never break the next one.
topo_reset() {
	_topo_clear "topo_reset: removed leftover"
	mkdir -p "$LAB_LOGS"
	# ip netns exec bind-mounts /etc/netns/<ns>/<file> over /etc/<file>, which
	# must exist; a --network none container has no /etc/resolv.conf.
	if [ ! -e /etc/resolv.conf ] && [ ! -L /etc/resolv.conf ]; then
		: >/etc/resolv.conf
	fi
	echo 1 >"$LAB_STATE/next"
}

# _topo_clear [<log prefix>]: the removal half of topo_reset (also the exit
# trap); logs "<prefix> N namespace(s)" when it removed any.
_topo_clear() {
	local ns pids removed=0 what=${1:-teardown: removed}
	for ns in $(ip netns list | awk '{print $1}' | grep '^ln-'); do
		pids=$(ip netns pids "$ns")
		if [ -n "$pids" ]; then
			# shellcheck disable=SC2086 # one pid per word
			kill -KILL $pids 2>/dev/null || true
		fi
		ip netns del "$ns" || lab_fail "cannot delete namespace $ns"
		removed=$((removed + 1))
	done
	rm -rf /etc/netns/ln-* "$LAB_STATE"
	if [ "$removed" -gt 0 ]; then
		lab_log "$what $removed namespace(s)"
	fi
}

# lab_begin starts a scenario: clean slate now, and a clean slate again on
# exit unless LAB_KEEP=1 (then the topology stays for inspection, and the
# next scenario's lab_begin removes it).
lab_begin() {
	topo_reset
	if [ "${LAB_KEEP:-0}" != 1 ]; then
		trap _topo_clear EXIT
	fi
}

# Every namespace's commands get their own lochnessd host lock
# (LOCHNESSD_HOST_LOCK): v1 runs one lochnessd per host, and here each
# namespace is a host (its own rule and table 5270), while all of them
# share one /var/run. Two daemons in one namespace share the lock, so the
# second is refused as on a real host.
ns_host_lock() { echo "$LAB_STATE/$1.host.lock"; }

ns_exec() {
	local name=$1
	shift
	LOCHNESSD_HOST_LOCK=$(ns_host_lock "$name") ip netns exec "ln-$name" "$@"
}

# ns_bg <name> <log> <cmd>...: start cmd in the background in namespace
# <name>, stdout and stderr to $LAB_LOGS/<log>; prints the pid. topo_reset
# kills it with its namespace.
ns_bg() {
	local name=$1 log=$2
	shift 2
	LOCHNESSD_HOST_LOCK=$(ns_host_lock "$name") ip netns exec "ln-$name" "$@" >"$LAB_LOGS/$log" 2>&1 &
	echo $!
	disown $! # no "Killed" job report when topo_reset kills it
}

# ns_etc <name>: the directory whose files replace /etc/<file> for commands
# run in that namespace (iproute2 bind-mounts them; /etc/<file> must exist,
# and topo_reset makes sure /etc/resolv.conf does).
ns_etc() { echo "/etc/netns/ln-$1"; }

# lab_wait <secs> <what> <cmd>...: runs cmd every 0.1 s until it succeeds,
# for at least <secs> seconds (whole seconds: a try in the second after
# the deadline still counts). cmd runs in this shell, so it may set
# variables for the caller; a test that must be negated or piped goes in
# a small function. On timeout it runs $LAB_ON_TIMEOUT if set (a command
# and its words, e.g. "lab_dump lan1"; set it with `local` in a calling
# function, or as a prefix: LAB_ON_TIMEOUT="lab_dump lan1" lab_wait ...),
# with its stdout sent to stderr, then fails the scenario with "timed out
# after <secs> s waiting for <what>" (a <secs> below 0, a deadline already
# past, tries once and reads as 0 s). It prints nothing to stdout, so it
# can run inside $(...).
lab_wait() {
	local secs=$1 what=$2 deadline
	shift 2
	deadline=$(($(date +%s) + secs))
	until "$@"; do
		if [ "$(date +%s)" -gt "$deadline" ]; then
			if [ -n "${LAB_ON_TIMEOUT:-}" ]; then
				# shellcheck disable=SC2086 # a command and its words
				$LAB_ON_TIMEOUT >&2 || true
			fi
			lab_fail "timed out after $((secs < 0 ? 0 : secs)) s waiting for $what"
		fi
		sleep 0.1
	done
}

# lab_stop <pid> <what>: SIGTERM to pid, then waits up to 5 s for it to
# exit; fails the scenario otherwise.
lab_stop() {
	kill -TERM "$1"
	lab_wait 5 "$2 to stop on SIGTERM" _lab_gone "$1"
}

_lab_gone() { ! kill -0 "$1" 2>/dev/null; }

# wait_for_log <log> <grep -E pattern> [seconds]: wait until the pattern
# shows up in $LAB_LOGS/<log> (default 5 s); fails the scenario otherwise,
# after printing the log.
wait_for_log() {
	local LAB_ON_TIMEOUT="_lab_cat_log $1"
	lab_wait "${3:-5}" "/$2/ in $1" grep -Eqs "$2" "$LAB_LOGS/$1"
}

_lab_cat_log() { cat "$LAB_LOGS/$1" 2>/dev/null || true; }

# log_errors <log>: prints the lines of $LAB_LOGS/<log> that say "error" in
# any case (nothing for a clean log), stamped or not, so a Go panic counts.
# lochnessd's stats lines are skipped: "<stamp> lochnessd: connmgr: stats"
# then only "+Name=N" or "Name=N" counters (cmd/lochnessd/run.go logStats).
# They are counters, not error reports, yet names such as +UDPSendErrors
# hold the word. A stats-shaped line with any other text still counts.
# Fails the scenario when the log is missing.
log_errors() {
	local stats='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z lochnessd: connmgr: stats( \+?[A-Z][A-Za-z0-9]*=[0-9]+)+$'
	[ -r "$LAB_LOGS/$1" ] || lab_fail "no log $LAB_LOGS/$1"
	grep -Ev "$stats" "$LAB_LOGS/$1" | grep -i error || true # no match is a clean log
}

# node_ip <node>: the node's own address. gw_wan_ip <node>: the public
# address its NAT router maps it to (topo_nat nodes only).
node_ip() { _topo_get "$1" ip; }
gw_wan_ip() { _topo_get "$1" wan; }

_topo_get() {
	[ -f "$LAB_STATE/$1.$2" ] || lab_fail "no $2 recorded for node '$1'"
	cat "$LAB_STATE/$1.$2"
}

_topo_put() { echo "$3" >"$LAB_STATE/$1.$2"; }

_topo_next_index() {
	local i
	i=$(cat "$LAB_STATE/next" 2>/dev/null) || lab_fail "topology state missing: call lab_begin first"
	[ "$i" -le 89 ] || lab_fail "at most 89 nodes per scenario"
	echo $((i + 1)) >"$LAB_STATE/next"
	echo "$i"
}

_topo_add_ns() {
	local name=$1
	if ip netns list | awk '{print $1}' | grep -qx "ln-$name"; then
		lab_fail "namespace for '$name' already exists"
	fi
	ip netns add "ln-$name" || lab_fail "cannot create namespace for '$name'"
	ip -n "ln-$name" link set lo up
	mkdir -p "/etc/netns/ln-$name"
}

_topo_check_name() {
	[[ $1 =~ ^[a-z][a-z0-9]{0,11}$ ]] || lab_fail "bad node name '$1' (lowercase letter, then up to 11 letters or digits)"
	[ "$1" != inet ] || lab_fail "'inet' is reserved for the internet namespace"
}

# topo_internet creates the internet namespace once; topo_lan and topo_nat
# call it, so scenarios rarely need to.
topo_internet() {
	ip netns list | awk '$1 == "ln-inet" {f = 1} END {exit !f}' && return 0 # one awk reading all input: a grep -q form failed once ~10 namespaces existed
	_topo_add_ns inet
	ip -n ln-inet link add br0 type bridge
	ip -n ln-inet addr add "$INET_IP/24" dev br0
	ip -n ln-inet addr add "$INET_IP2/24" dev br0
	ip -n ln-inet link set br0 up
}

# topo_lan N: nodes lan1..lanN directly on the internet bridge, no NAT, so
# they and inet all reach each other's addresses.
topo_lan() {
	local n=$1 k i name
	[[ $n =~ ^[1-9][0-9]*$ ]] || lab_fail "topo_lan: bad node count '$n'"
	topo_internet
	for ((k = 1; k <= n; k++)); do
		name=lan$k
		_topo_check_name "$name"
		i=$(_topo_next_index) || exit 1
		_topo_add_ns "$name"
		ip link add "lnb$i" netns ln-inet type veth peer name eth0 netns "ln-$name"
		ip -n ln-inet link set "lnb$i" master br0 up
		ip -n "ln-$name" addr add "203.0.113.$((100 + i))/24" dev eth0
		ip -n "ln-$name" link set eth0 up
		_topo_put "$name" ip "203.0.113.$((100 + i))"
	done
}

# topo_nat <easy|hard|blocked> <node>...: each node behind its own NAT
# router gw-<node> of that kind. Call it once per kind to mix kinds.
topo_nat() {
	local kind=$1 name i gw wan
	shift
	case $kind in
	easy | hard | blocked) ;;
	*) lab_fail "topo_nat: unknown kind '$kind' (easy, hard or blocked)" ;;
	esac
	[ $# -gt 0 ] || lab_fail "topo_nat $kind: no nodes named"
	topo_internet
	for name in "$@"; do
		_topo_check_name "$name"
		i=$(_topo_next_index) || exit 1
		gw=ln-gw-$name
		wan=203.0.113.$((10 + i))
		_topo_add_ns "gw-$name"
		_topo_add_ns "$name"
		ip link add "lnw$i" netns ln-inet type veth peer name wan netns "$gw"
		ip -n ln-inet link set "lnw$i" master br0 up
		ip -n "$gw" addr add "$wan/24" dev wan
		ip -n "$gw" link set wan up
		ip link add lan netns "$gw" type veth peer name eth0 netns "ln-$name"
		ip -n "$gw" addr add "10.0.$i.1/24" dev lan
		ip -n "$gw" link set lan up
		ip -n "ln-$name" addr add "10.0.$i.2/24" dev eth0
		ip -n "ln-$name" link set eth0 up
		ip -n "ln-$name" route add default via "10.0.$i.1"
		ip netns exec "$gw" sysctl -qw net.ipv4.ip_forward=1
		case $kind in
		easy | blocked) ip netns exec "$gw" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE ;;
		hard) ip netns exec "$gw" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE --random-fully ;;
		esac || lab_fail "iptables NAT rule for gw-$name"
		# A home router's firewall drops unsolicited UDP to itself. Dropped
		# before conntrack confirms it, such a packet leaves no entry; an
		# accepted one (closed port) would leave one that clashes with the
		# node's later mapping to the same peer, and MASQUERADE would then
		# move the node to another port, so hole punching could not work.
		ip netns exec "$gw" iptables -A INPUT -i wan -p udp -m conntrack --ctstate NEW -j DROP ||
			lab_fail "iptables INPUT drop for gw-$name"
		if [ "$kind" = blocked ]; then
			ip netns exec "$gw" iptables -A FORWARD -i lan -p udp -j DROP || lab_fail "iptables UDP drop for gw-$name"
		fi
		_topo_put "$name" ip "10.0.$i.2"
		_topo_put "$name" wan "$wan"
		_topo_put "$name" kind "$kind"
	done
}
