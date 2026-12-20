#!/usr/bin/env bash
# ios-derp-peer (plan 4 Phase 8, M-8.3): a DERP-only lab node for the
# phone. It runs lochnessd in its own podman container (name prefix
# lochness-iosderp, label lochness-iosderp=1) on the podman machine's
# default network, with every outgoing UDP packet dropped inside the
# container (DNS excepted), so it reaches the server and the phone only
# over the server's DERP relay (TCP). It joins the server you give it
# (the Mac's LAN lochness-server).
#
# Host side (the Mac; podman must already run, this script never starts,
# stops or changes the podman machine; it touches only its own container):
#   lab/scenarios/ios-derp-peer.sh --check --server URL --authkey-file FILE
#       bring the node up, print its node key and the path kind of every
#       peer, then remove the container (fails when a peer is direct: the
#       UDP block did not hold; or when there are peers and none is on
#       derp after IOSDERP_WAIT seconds)
#   lab/scenarios/ios-derp-peer.sh --up --server URL --authkey-file FILE
#       the same, but leave the node running (for M-8.3)
#   lab/scenarios/ios-derp-peer.sh --status     lochness status in it
#   lab/scenarios/ios-derp-peer.sh --ping IP    ping IP over the overlay from it
#   lab/scenarios/ios-derp-peer.sh --flap SECONDS COUNT
#       COUNT times: lochness down, wait SECONDS, lochness up, wait SECONDS;
#       each down and up is a netmap change for every other node (the M-8.4
#       soak: --flap 30 60 is two changes a minute for an hour)
#   lab/scenarios/ios-derp-peer.sh --down       remove the container
# The auth key goes to `lochness up --authkey -` on stdin; it is never in
# an argument or printed. FILE "-" reads it from this script's stdin.
#
# In the lab: lab/run.sh runs every lab/scenarios/*.sh with no arguments,
# so with none (and LAB_DIR set) this is a lab scenario of its own: the
# same UDP block on lan2's namespace, lan1 and lan2 join the lab server,
# and lan2's path to lan1 must be derp(900) with pings both ways.
#
# Environment (host side):
#   IOSDERP_NAME      container name (default lochness-iosderp; must start
#                     with lochness-iosderp)
#   IOSDERP_HOSTNAME  the node's hostname (default ios-derp-peer)
#   IOSDERP_IMAGE     image (default: the lab image, localhost/lochness-lab:
#                     <hash of lab/Containerfile>, built when missing, which
#                     needs the network once)
#   IOSDERP_NO_BUILD=1  use bin/linux-$ARCH as it is (no make build-linux)
#   IOSDERP_WAIT      seconds --check/--up wait for the peers' paths (default 30)
#   IOSDERP_SLEEP     the command for the waits of --flap and the path poll
#                     (default sleep; the selftest passes :)
#   LOCHNESS_PODMAN   podman executable (default podman)
#
# Exit codes: 0 ok, 1 failed, 2 usage, 3 no podman (or the machine is not
# running), 4 image, 5 host build.
set -euo pipefail

EXIT_FAIL=1 EXIT_USAGE=2 EXIT_NO_PODMAN=3 EXIT_IMAGE=4 EXIT_BUILD=5

# block_udp <cmd-prefix>...: drops every outgoing UDP packet but loopback
# and DNS, for IPv4 and, where ip6tables works, IPv6 (a network without
# IPv6 needs no rule: a failure there is a warning); run with the prefix
# (ns_exec <node> in the lab, nothing in the container).
block_udp() {
	"$@" iptables -A OUTPUT -o lo -j ACCEPT &&
		"$@" iptables -A OUTPUT -p udp --dport 53 -j ACCEPT &&
		"$@" iptables -A OUTPUT -p udp -j DROP || return 1
	if ! { "$@" ip6tables -A OUTPUT -o lo -j ACCEPT &&
		"$@" ip6tables -A OUTPUT -p udp --dport 53 -j ACCEPT &&
		"$@" ip6tables -A OUTPUT -p udp -j DROP; } 2>/dev/null; then
		echo "ios-derp-peer: warning: ip6tables failed, IPv6 UDP is not blocked" >&2
	fi
}

# ---- in the lab (lab/run.sh; no arguments) ----
# At the top level, as every other scenario sources the lab libraries (so
# their globals, e.g. node.sh's declare -A IP4 PID, stay global).
if [ $# -eq 0 ] && [ -n "${LAB_DIR:-}" ] && [ -n "${LAB_BIN:-}" ]; then
	# shellcheck source=lab/lib/topo.sh
	. "$LAB_DIR/lib/topo.sh"
	# shellcheck source=lab/lib/node.sh
	. "$LAB_DIR/lib/node.sh"
	lab_begin
	LIMIT=20
	topo_lan 2 # lan1 stands in for the phone, lan2 is the fixture's node
	block_udp ns_exec lan2 || lab_fail "blocking lan2's UDP failed (iptables)"
	lab_server
	lab_nodes lan1 lan2
	joined=$(date +%s)
	wait_path lan2 lan1 "derp(900)" "$joined" "$LIMIT"
	wait_path lan1 lan2 "derp(900)" "$joined" "$LIMIT"
	ping_peer lan2 lan1
	ping_peer lan1 lan2
	line=$(cli lan2 status | awk '$1 == "peer:"')
	path=$(awk '{print $(NF-1)}' <<<"$line")
	[ "$path" = "derp(900)" ] || lab_fail "lan2: peer path '$path' after the pings, want derp(900): $line"
	lab_log "ios-derp-peer: UDP-blocked node reaches lan1 over derp(900) only ($(($(date +%s) - joined)) s)"
	exit 0
fi

# ---- in the container (--in-container; started by --up/--check) ----
in_container() {
	block_udp || {
		echo "ios-derp-peer: blocking UDP failed (iptables)" >&2
		exit "$EXIT_FAIL"
	}
	echo "ios-derp-peer: outgoing UDP dropped (DNS excepted)"
	exec /opt/lochness/bin/lochnessd --tun=lochness0 --state /var/lib/lochness
}

# ---- host side ----
say() { echo "ios-derp-peer: $*"; }
die() { # <code> <message>
	echo "ios-derp-peer: $2" >&2
	exit "$1"
}

usage() {
	sed -n '/^# Host side/,/^# Exit codes/p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit "$EXIT_USAGE"
}

PODMAN=${LOCHNESS_PODMAN:-podman}
NAME=${IOSDERP_NAME:-lochness-iosderp}
HOSTNAME_=${IOSDERP_HOSTNAME:-ios-derp-peer}
WAIT=${IOSDERP_WAIT:-30}
SLEEP=${IOSDERP_SLEEP:-sleep} # the selftest passes ":"
HERE=$(cd "$(dirname "$0")" && pwd)
LAB=$(dirname "$HERE")
ROOT=$(dirname "$LAB")

pm() { "$PODMAN" "$@"; }
ex() { pm exec "$NAME" /opt/lochness/bin/"$1" "${@:2}"; }

need_podman() {
	command -v "$PODMAN" >/dev/null 2>&1 || die "$EXIT_NO_PODMAN" "no podman: '$PODMAN' not found (set LOCHNESS_PODMAN)"
	pm info >/dev/null 2>&1 ||
		die "$EXIT_NO_PODMAN" "no podman: '$PODMAN info' failed, so the podman machine is not running. Start it yourself (podman machine start); this script never starts or stops it"
}

podman_arch() {
	case $(pm info --format '{{.Host.Arch}}') in
	arm64 | aarch64) echo arm64 ;;
	amd64 | x86_64) echo amd64 ;;
	*) die "$EXIT_FAIL" "unsupported podman host arch" ;;
	esac
}

ensure_image() {
	local sum tag
	if [ -n "${IOSDERP_IMAGE:-}" ]; then
		echo "$IOSDERP_IMAGE"
		return
	fi
	# shellcheck source=lab/lib/hash.sh
	. "$LAB/lib/hash.sh"
	sum=$(lab_hash "$LAB/Containerfile" 2>/dev/null) && [ -n "$sum" ] || die "$EXIT_IMAGE" "cannot hash lab/Containerfile"
	tag=localhost/lochness-lab:${sum:0:12}
	if ! pm image exists "$tag"; then
		say "building $tag" >&2
		pm build -q -t "$tag" -f "$LAB/Containerfile" "$LAB" >/dev/null ||
			die "$EXIT_IMAGE" "building the lab image failed (offline? it needs the network once), or set IOSDERP_IMAGE to an image with bash and iptables"
	fi
	echo "$tag"
}

# ours: the container exists and carries this script's label (so --down
# and the cleanup never remove another container that happens to share
# the name).
ours() { [ "$(pm container inspect --format '{{index .Config.Labels "lochness-iosderp"}}' "$NAME" 2>/dev/null)" = 1 ]; }
exists() { pm container exists "$NAME" 2>/dev/null; }

remove() {
	if ours; then
		pm rm -f "$NAME" >/dev/null && say "removed container $NAME"
	elif exists; then
		die "$EXIT_FAIL" "container $NAME exists but is not this script's (no lochness-iosderp label): left alone"
	fi
}

# up_node <server-url> <authkey-file>: starts the container and brings
# the node up on the server.
up_node() {
	local url=$1 keyfile=$2 key arch bin image i out
	if [ "$keyfile" = - ]; then key=$(cat); else key=$(cat "$keyfile") || die "$EXIT_USAGE" "cannot read the auth key file $keyfile"; fi
	[ -n "$key" ] || die "$EXIT_USAGE" "the auth key is empty"
	arch=$(podman_arch)
	bin=$ROOT/bin/linux-$arch
	if [ "${IOSDERP_NO_BUILD:-0}" != 1 ]; then
		make -s -C "$ROOT" build-linux ARCH="$arch" >/dev/null || die "$EXIT_BUILD" "make build-linux ARCH=$arch failed"
	fi
	[ -x "$bin/lochnessd" ] && [ -x "$bin/lochness" ] || die "$EXIT_BUILD" "no $bin/lochnessd or lochness (run make build-linux ARCH=$arch)"
	image=$(ensure_image)
	remove
	pm run -d --name "$NAME" --label lochness-iosderp=1 --cap-add NET_ADMIN --device /dev/net/tun \
		-v "$bin:/opt/lochness/bin:ro" -v "$LAB:/lab:ro" "$image" \
		bash /lab/scenarios/ios-derp-peer.sh --in-container >/dev/null || die "$EXIT_FAIL" "podman run failed"
	for ((i = 0; i < 50; i++)); do
		pm exec "$NAME" test -S /var/run/lochnessd.sock 2>/dev/null && break
		pm container exists "$NAME" && [ "$(pm container inspect --format '{{.State.Running}}' "$NAME")" = true ] || break
		sleep 0.2
	done
	pm exec "$NAME" test -S /var/run/lochnessd.sock 2>/dev/null || {
		pm logs "$NAME" 2>&1 | tail -n 20 >&2
		die "$EXIT_FAIL" "lochnessd did not start in $NAME (log above)"
	}
	if ! out=$(printf '%s\n' "$key" | pm exec -i "$NAME" /opt/lochness/bin/lochness up --server "$url" --authkey - --hostname "$HOSTNAME_" 2>&1); then
		pm logs "$NAME" 2>&1 | tail -n 20 >&2
		die "$EXIT_FAIL" "lochness up failed: $out"
	fi
	say "$out"
}

# report [strict]: prints the node key and every peer's path kind,
# polling once a second, at most WAIT times, while a peer's path is still
# unknown ("-" or "none"); fails on a direct path, and with strict
# (--check) also when peers exist but none is on derp by then.
report() {
	local st nodekey peers kinds i rc=0 derp=0
	for ((i = 0; ; i++)); do
		st=$(ex lochness status) || die "$EXIT_FAIL" "lochness status failed in $NAME"
		peers=$(awk '$1 == "peer:" {print $2, $(NF-1)}' <<<"$st")
		if ! grep -qxE -- '-|none' < <(awk '{print $2}' <<<"$peers") || [ "$i" -ge "$WAIT" ]; then break; fi
		$SLEEP 1
	done
	nodekey=$(awk '$1 == "self:" {print $NF}' <<<"$st")
	[ -n "$nodekey" ] || die "$EXIT_FAIL" "no self line in lochness status: $st"
	echo "node key: $nodekey"
	if [ -z "$peers" ]; then
		echo "peers: none"
		return 0
	fi
	echo "peer path kinds:"
	while read -r name path; do
		kinds=${path%%(*}
		[ "$kinds" = - ] && kinds=none
		[ "$kinds" = derp ] && derp=1
		printf '  %s\t%s\t(%s)\n' "$name" "$kinds" "$path"
		if [ "$kinds" = direct ]; then
			echo "ios-derp-peer: $name is direct: the UDP block did not hold" >&2
			rc=1
		fi
	done <<<"$peers"
	if [ "${1:-}" = strict ] && [ "$derp" = 0 ]; then
		echo "ios-derp-peer: no peer on derp after ${WAIT} s (is the server's DERP relay reachable from the container?)" >&2
		rc=1
	fi
	return "$rc"
}

# flap <seconds> <count>: the node goes down and up count times (the
# server keeps its registration, so `lochness up` needs no key).
flap() {
	local i out
	for ((i = 1; i <= $2; i++)); do
		out=$(ex lochness down 2>&1) || die "$EXIT_FAIL" "flap $i: lochness down failed: $out"
		say "flap $i/$2: down"
		$SLEEP "$1"
		out=$(ex lochness up --hostname "$HOSTNAME_" 2>&1) || die "$EXIT_FAIL" "flap $i: lochness up failed: $out"
		say "flap $i/$2: up"
		$SLEEP "$1"
	done
}

parse_join() { # <args>...: sets URL and KEYFILE
	URL='' KEYFILE=''
	while [ $# -gt 0 ]; do
		case $1 in
		--server) [ $# -ge 2 ] || usage; URL=$2; shift 2 ;;
		--authkey-file) [ $# -ge 2 ] || usage; KEYFILE=$2; shift 2 ;;
		*) usage ;;
		esac
	done
	[ -n "$URL" ] && [ -n "$KEYFILE" ] || usage
}

main() {
	[ $# -gt 0 ] || usage # the lab mode ran above
	local mode=$1
	shift
	case $mode in
	--in-container) in_container ;;
	--check | --up)
		parse_join "$@"
		case $NAME in lochness-iosderp*) ;; *) die "$EXIT_USAGE" "IOSDERP_NAME must start with lochness-iosderp" ;; esac
		need_podman
		if [ "$mode" = --check ]; then trap 'remove || true' EXIT; fi
		up_node "$URL" "$KEYFILE"
		if [ "$mode" = --check ]; then report strict || exit "$EXIT_FAIL"; else report || exit "$EXIT_FAIL"; fi
		if [ "$mode" = --up ]; then
			say "left running as $NAME: $0 --status, --ping <ip>, --down"
		fi
		;;
	--status | --down | --ping | --flap)
		case $NAME in lochness-iosderp*) ;; *) die "$EXIT_USAGE" "IOSDERP_NAME must start with lochness-iosderp" ;; esac
		need_podman
		case $mode in
		--status) [ $# -eq 0 ] || usage; ours || die "$EXIT_FAIL" "no container $NAME of this script"; ex lochness status ;;
		--ping) [ $# -eq 1 ] || usage; ours || die "$EXIT_FAIL" "no container $NAME of this script"; pm exec "$NAME" ping -c 5 -W 2 "$1" ;;
		--down) [ $# -eq 0 ] || usage; remove ;;
		--flap)
			[ $# -eq 2 ] && [[ $1 =~ ^[1-9][0-9]*$ && $2 =~ ^[1-9][0-9]*$ ]] || usage
			ours || die "$EXIT_FAIL" "no container $NAME of this script"
			flap "$1" "$2"
			;;
		esac
		;;
	*) usage ;;
	esac
}

main "$@"
