# shellcheck shell=bash
# lab/lib/node.sh: a lochness-server plus lochnessd nodes in a topology made
# with lab/lib/topo.sh. Source it after topo.sh. The server listens on
# $INET_IP:$PORT with its embedded DERP relay (region 900) and STUN
# responder (UDP 3478). A node's daemon logs to $LAB_LOGS/lochnessd-<node>.log
# and serves its local API on $(sock <node>).
#
# Globals the functions fill:
#   SKEY, AUTH    the server key and a reusable pre-auth key (lab_server_init;
#                 the key is also in $LAB_STATE/authkey, owner-only)
#   PID[<node>]   the node's lochnessd pid (lab_join)
#   UP_OUT        the output of the last `lochness up` (lab_join)
#   IP4[<node>]   the node's overlay IPv4 address (lab_nodes)
# A scenario may set DFLAGS[<node>] (extra lochnessd flags, space
# separated) before the node starts.
# Every failure here that involves a node runs lab_dump on it first.

PORT=8080
TUN=lochness0
SRV=$LAB_BIN/lochness-server
D=$LAB_BIN/lochnessd
CLI=$LAB_BIN/lochness
URL=http://$INET_IP:$PORT
declare -A IP4 PID DFLAGS

# lab_server_init makes the server's state in the internet namespace and
# a reusable pre-auth key (see SKEY and AUTH above).
lab_server_init() {
	ns_exec inet "$SRV" init --state "$LAB_STATE/server" >/dev/null || lab_fail "lochness-server init"
	SKEY=$(ns_exec inet "$SRV" key --state "$LAB_STATE/server") || lab_fail "lochness-server key"
	AUTH=$(ns_exec inet "$SRV" preauthkey create --reusable --state "$LAB_STATE/server") ||
		lab_fail "lochness-server preauthkey create"
	(umask 077 && printf '%s\n' "$AUTH" >"$LAB_STATE/authkey")
}

# lab_server_start <log>: starts lochness-server on $INET_IP:$PORT, output
# to $LAB_LOGS/<log>, waits until it serves and prints its pid.
lab_server_start() {
	local pid
	pid=$(ns_bg inet "$1" "$SRV" serve --state "$LAB_STATE/server" --listen "$INET_IP:$PORT")
	wait_for_log "$1" "serving on $INET_IP:$PORT, server key $SKEY" 10
	echo "$pid"
}

# lab_server: lab_server_init, then lab_server_start server.log.
lab_server() {
	lab_server_init
	lab_server_start server.log >/dev/null
}

sock() { echo "$LAB_STATE/$1.sock"; }

cli() { # <node> <lochness args>...
	local n=$1
	shift
	ns_exec "$n" "$CLI" --socket "$(sock "$n")" "$@"
}

# lab_daemon <node> [log]: starts lochnessd in the node's namespace (log
# default lochnessd-<node>.log), with its own /etc/netns resolv.conf (a
# copy of the container's unless the scenario wrote one), waits until its
# local API listens and prints its pid.
lab_daemon() {
	local n=$1 log=${2:-lochnessd-$1.log} pid
	# MagicDNS manages the node's /etc/resolv.conf: each node gets its own
	# copy first, so no daemon rewrites the container's shared one.
	[ -e "$(ns_etc "$n")/resolv.conf" ] || cp /etc/resolv.conf "$(ns_etc "$n")/resolv.conf"
	local extra=()
	read -r -a extra <<<"${DFLAGS[$n]:-}"
	pid=$(ns_bg "$n" "$log" "$D" --tun="$TUN" --state "$LAB_STATE/$n-state" --socket "$(sock "$n")" "${extra[@]}")
	wait_for_log "$log" "lochnessd: listening on $(sock "$n")" 10
	echo "$pid"
}

# lab_join <node> [authkey-file|-]: starts the node's lochnessd and brings
# it up on the server as hostname <node>, with the auth key from the file
# (default $LAB_STATE/authkey) or, given -, from stdin. Fills PID[<node>]
# and UP_OUT.
lab_join() {
	local n=$1 key=${2:-$LAB_STATE/authkey} flag
	# shellcheck disable=SC2034 # PID is for the scenarios
	PID[$n]=$(lab_daemon "$n" </dev/null)
	if [ "$key" = - ]; then flag=(--authkey -); else flag=(--authkey-file "$key"); fi
	UP_OUT=$(cli "$n" up --server "$URL" "${flag[@]}" --hostname "$n" 2>&1) || {
		lab_dump "$n"
		lab_fail "$n: lochness up failed: $UP_OUT"
	}
	lab_log "$n: $UP_OUT"
}

# lab_nodes <node>...: lab_join each node, then fill IP4[<node>].
lab_nodes() {
	local n
	for n in "$@"; do lab_join "$n"; done
	for n in "$@"; do
		IP4[$n]=$(cli "$n" ip -4) || {
			lab_dump "$n"
			lab_fail "$n: lochness ip -4 failed"
		}
	done
}

# lab_other <node> <a> <b>: the one of a and b that is not node.
lab_other() { if [ "$1" = "$2" ]; then echo "$3"; else echo "$2"; fi; }

# status_has <node> <grep -E pattern>: the node's `lochness status` has a
# matching line; status_lacks: it has none. Both are false when status
# fails. (They grep a captured copy: a `| grep -q` under pipefail can fail
# through SIGPIPE.)
status_has() {
	local st
	st=$(cli "$1" status 2>/dev/null) || return 1
	grep -Eq "$2" <<<"$st"
}
status_lacks() {
	local st
	st=$(cli "$1" status 2>/dev/null) || return 1
	! grep -Eq "$2" <<<"$st"
}

# peer_path <node> <peer>: the path column (the field before the endpoint)
# of the node's peer line for <peer> (matched by hostname).
peer_path() { cli "$1" status | awk -v p="$2" '$1 == "peer:" && $2 == p {print $(NF-1)}'; }

# wait_path <node> <peer> <prefix> <since> <limit>: waits until the node's
# path to <peer> starts with <prefix>, at most <limit> seconds after the
# epoch second <since>; fails the scenario otherwise.
wait_path() {
	# shellcheck disable=SC2034 # LAB_ON_TIMEOUT is read by lab_wait
	local n=$1 o=$2 want=$3 since=$4 limit=$5 LAB_ON_TIMEOUT="_lab_path_dump $1 $2"
	lab_wait $((since + limit - $(date +%s))) "$n's path to $o to start with $want, $limit s after $since" \
		_lab_path_is "$n" "$o" "$want"
	lab_log "$n: path to $o $LAB_PATH ($(($(date +%s) - since)) s)"
}

# _lab_path_is <node> <peer> <prefix>: sets LAB_PATH to the path now.
_lab_path_is() {
	LAB_PATH=$(peer_path "$1" "$2") || LAB_PATH=
	[[ $LAB_PATH == "$3"* ]]
}

_lab_path_dump() {
	echo "$1: last path to $2 '${LAB_PATH:-}'"
	lab_dump "$1" "$2"
}

# lab_dump <node>...: each node's daemon log and status, to stderr.
lab_dump() {
	local n
	for n in "$@"; do
		echo "--- lochnessd-$n.log" >&2
		cat "$LAB_LOGS/lochnessd-$n.log" >&2 || true
		cli "$n" status >&2 || true
		# The kernel side: whether the routes went or packets just did not flow.
		echo "--- $n: ip rule; table 5270; mangle; addresses" >&2
		ns_exec "$n" ip rule >&2 || true
		ns_exec "$n" ip route show table 5270 >&2 || true
		ns_exec "$n" iptables -w -t mangle -S >&2 || true
		ns_exec "$n" ip addr show >&2 || true
	done
}

# ping_peer <from> <to> [tries] [addr]: one overlay ping from <from> to
# <addr> (default IP4[<to>]) must succeed within <tries> tries (default
# 10; each waits up to 2 s for the reply).
ping_peer() {
	local tries=${3:-10} addr=${4:-${IP4[$2]}}
	while [ "$tries" -gt 0 ]; do
		if ns_exec "$1" ping -c 1 -W 2 "$addr" >/dev/null 2>&1; then
			lab_log "$1 -> $2 ($addr) ok"
			return 0
		fi
		tries=$((tries - 1))
	done
	lab_dump "$1" "$2"
	lab_fail "$1 cannot ping $2 ($addr) over the overlay"
}
