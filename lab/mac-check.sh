#!/usr/bin/env bash
# mac-check.sh: the manual macOS checks of the lochness gate reviews, in
# one command. A Linux WireGuard peer runs in its own podman container (name
# prefix lochness-maccheck-) with a published port the Mac reaches at
# 127.0.0.1; the Mac side is the real darwin lochnessd on a real utun, which
# needs root, so this script asks sudo for just that daemon.
#
#   lab/mac-check.sh static   check 1: static peer file, no server
#   lab/mac-check.sh join     check 2: lochness-server + lochness up
#   lab/mac-check.sh derp-direct
#                             check 3: peer first on the DERP relay, then direct
#   lab/mac-check.sh roam     check 4: a network change; the tunnel recovers
#   lab/mac-check.sh intunnel check 5: in-tunnel TCP on the utun (plan 8): the
#                             peer echoes 10 MiB through the Mac's in-tunnel :22
#   lab/mac-check.sh clean    remove this script's containers, temp dirs and
#                             the lo0 alias roam adds
#
# Run it as yourself, not under sudo: it runs `sudo` for the daemon (you get
# a password prompt once, up front) and stops that daemon again at the end.
#
# Environment:
#   MACCHECK_TUN       Mac TUN device (default utun). "userspace" runs the
#                      daemon without root on the rootless netstack: no utun,
#                      route or Mac-side ping checks, only the Linux peer's
#                      ping of the Mac. For trying the script without sudo.
#   MACCHECK_KEEP=1    leave containers, daemon and temp dir up at the end
#   MACCHECK_POOL      overlay IPv4 pool, an IPv4 CIDR written as its network
#                      address (default 10.213.0.0/16). join, derp-direct and
#                      roam pass it to `lochness-server init --ipv4-pool`, and
#                      static takes its first two addresses. Keep it off
#                      100.64.0.0/10: real Tailscale on the Mac routes all of it.
#   MACCHECK_MAC_IP    static: the Mac's overlay address (default: the pool's
#                      first address, 10.213.0.1)
#   MACCHECK_PEER_IP   static: the peer's overlay address (default: the pool's
#                      second address, 10.213.0.2)
#   MACCHECK_IMAGE     container image (default docker.io/library/alpine:3.22,
#                      whose busybox has ping, nc -u -l -v, netstat, pgrep, pkill; no package install).
#                      The peer node of join, derp-direct, roam and intunnel needs
#                      iproute2's ip (policy rules, plan 3): pass the lab image
#                      (MACCHECK_IMAGE=localhost/lochness-lab:<tag>, from lab/run.sh)
#   MACCHECK_PEER_PORT published UDP port, static (default 51820)
#   MACCHECK_MAC_PORT  the Mac's WireGuard port, static (default 51821)
#   MACCHECK_SRV_PORT  published TCP port of the server, join, derp-direct, roam
#                      (default 8080; the server listens on it inside too)
#   MACCHECK_STUN_PORT published UDP port of the server's STUN responder,
#                      join, derp-direct and roam (default 3478)
#   MACCHECK_DIRECT_SECS  derp-direct: deadline for the direct path (default 60)
#   MACCHECK_ROAM      roam: "alias" (default; add and remove an alias address
#                      on lo0, which needs sudo) or "manual" (you switch
#                      Wi-Fi or networks when asked)
#   MACCHECK_ROAM_SECS roam: deadline for each change and each recovery
#                      (default 30; manual mode waits 4x for you)
#   MACCHECK_ALIAS_IP  roam: the lo0 alias (default 192.0.2.77, TEST-NET-1)
#
# Exit: 0 every step passed, 1 a step failed, 2 usage or missing prerequisite.
set -eu
set -o pipefail

PREFIX=lochness-maccheck
PEER=$PREFIX-peer
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
TUN=${MACCHECK_TUN:-utun}
IMAGE=${MACCHECK_IMAGE:-docker.io/library/alpine:3.22}
POOL=${MACCHECK_POOL:-10.213.0.0/16}
PEER_PORT=${MACCHECK_PEER_PORT:-51820}
MAC_PORT=${MACCHECK_MAC_PORT:-51821}
SRV_PORT=${MACCHECK_SRV_PORT:-8080}
STUN_PORT=${MACCHECK_STUN_PORT:-3478}
DIRECT_SECS=${MACCHECK_DIRECT_SECS:-60}
ROAM=${MACCHECK_ROAM:-alias}
ROAM_SECS=${MACCHECK_ROAM_SECS:-30}
ALIAS_IP=${MACCHECK_ALIAS_IP:-192.0.2.77}
TMPBASE=/private/tmp # shared into the podman machine (/tmp is a symlink to it)
BIN=$ROOT/bin/darwin-arm64
# The server's state is container-local: its admin socket cannot be made
# on the /state bind mount (chmod of a socket there fails: "invalid
# argument" on podman's virtiofs).
SRV_STATE=/var/lib/lochness-server

# ip2int <a.b.c.d>: the address as a 32-bit integer.
ip2int() {
	local a b c d
	IFS=. read -r a b c d <<<"$1"
	printf '%s' $(((a << 24) | (b << 16) | (c << 8) | d))
}

int2ip() { printf '%s' "$(($1 >> 24 & 255)).$(($1 >> 16 & 255)).$(($1 >> 8 & 255)).$(($1 & 255))"; }

# pool_init checks $POOL before anything starts (four octets, /8 to /30
# as the server accepts, no host bits) and sets the static addresses from
# it. prereqs calls it.
pool_init() {
	local o1 o2 o3 o4 o bad="MACCHECK_POOL $POOL is not an IPv4 CIDR (a.b.c.d/n)"
	case $POOL in
	*[!0-9./]* | 0[0-9]* | *.0[0-9]* | */0*) die "$bad" ;; # leading zeros: netip refuses them
	[0-9]*.[0-9]*.[0-9]*.[0-9]*/[0-9]*) ;;
	*) die "$bad" ;;
	esac
	POOL_BITS=${POOL#*/}
	IFS=. read -r o1 o2 o3 o4 <<<"${POOL%/*}"
	for o in "$o1" "$o2" "$o3" "$o4" "$POOL_BITS"; do
		case $o in '' | *[!0-9]*) die "$bad" ;; esac
	done
	# read drops a trailing dot ("10.213.0.0./16"): the parts must rebuild it.
	[ "$o1.$o2.$o3.$o4/$POOL_BITS" = "$POOL" ] || die "$bad"
	for o in "$o1" "$o2" "$o3" "$o4"; do [ "$o" -le 255 ] || die "$bad"; done
	{ [ "$POOL_BITS" -ge 8 ] && [ "$POOL_BITS" -le 30 ]; } || die "MACCHECK_POOL $POOL: the length must be /8 to /30"
	POOL_MASK=$(((0xffffffff << (32 - POOL_BITS)) & 0xffffffff))
	POOL_NET=$(ip2int "${POOL%/*}")
	[ $((POOL_NET & POOL_MASK)) = "$POOL_NET" ] || die "MACCHECK_POOL $POOL has host bits set; write its network address"
	MAC_IP=${MACCHECK_MAC_IP:-$(int2ip $((POOL_NET + 1)))}
	PEER_IP=${MACCHECK_PEER_IP:-$(int2ip $((POOL_NET + 2)))}
}

in_pool() { [ $(($(ip2int "$1") & POOL_MASK)) = "$POOL_NET" ]; } # <a.b.c.d>

# pool_report <prefix> [iface]: a note for every address inside $POOL on an
# interface other than [iface] (the lochness utun): something else there
# overlaps the overlay, and routes may go the wrong way.
pool_report() {
	local f a
	for f in $(ifconfig -l); do
		[ "$f" = "${2:-}" ] && continue
		for a in $(ifconfig "$f" 2>/dev/null | awk '$1 == "inet" {print $2}'); do
			in_pool "$a" && say "$1note: $f holds $a, inside MACCHECK_POOL $POOL; that interface overlaps the overlay, pick another pool"
		done
	done
	return 0
}

TMP=
FAILS=0
STEPS=0

say() { printf '%s\n' "$*"; }
pass() { STEPS=$((STEPS + 1)); printf 'PASS  %s\n' "$*"; }
fail() { STEPS=$((STEPS + 1)); FAILS=$((FAILS + 1)); printf 'FAIL  %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; }
die() { printf 'mac-check: %s\n' "$*" >&2; exit 2; }

usage() {
	sed -n '2,/^set -eu/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2
	exit 2
}

alive() { # <pid>: running? (root's process: ask sudo when it was started with it)
	kill -0 "$1" 2>/dev/null || sudo -n kill -0 "$1" 2>/dev/null
}

use_sudo() { [ "$TUN" != userspace ]; }

# --- cleanup ---------------------------------------------------------------

stop_daemons() { # <dir>: stop a daemon this script started in <dir>
	local d=$1 pid
	[ -f "$d/daemon.pid" ] || return 0
	pid=$(cat "$d/daemon.pid" 2>/dev/null || true)
	[ -n "$pid" ] || return 0
	# yours (userspace mode) or root's (utun mode, which needs sudo)
	kill -TERM "$pid" 2>/dev/null || sudo kill -TERM "$pid" 2>/dev/null || true
	local i=0
	while [ "$i" -lt 50 ] && alive "$pid"; do
		sleep 0.1
		i=$((i + 1))
	done
	rm -f "$d/daemon.pid"
}

remove_containers() {
	local names n
	names=$(podman ps -a --format '{{.Names}}' 2>/dev/null | grep "^$PREFIX-" || true)
	for n in $names; do podman rm -f "$n" >/dev/null 2>&1 && say "removed container $n"; done
}

ALIAS_ADDED=0 # set by cmd_roam once it adds the alias
alias_up() {
	local out
	out=$(ifconfig lo0 2>/dev/null) || return 1
	grep -qF "inet $ALIAS_IP " <<<"$out"
}

undo_alias() { # remove the lo0 alias roam adds (a no-op when it is not there)
	alias_up || return 0
	if sudo ifconfig lo0 -alias "$ALIAS_IP"; then say "removed alias $ALIAS_IP from lo0"; else warn "could not remove $ALIAS_IP from lo0: sudo ifconfig lo0 -alias $ALIAS_IP"; fi
}

cleanup_run() { # at the end of static/join/derp-direct/roam
	if [ "$ALIAS_ADDED" = 1 ]; then undo_alias; fi
	if [ "${MACCHECK_KEEP:-0}" = 1 ]; then
		say "MACCHECK_KEEP=1: left $PEER, the daemon and $TMP in place; run 'lab/mac-check.sh clean'"
		return 0
	fi
	[ -n "$TMP" ] && stop_daemons "$TMP"
	remove_containers
	if [ -n "$TMP" ] && [ -d "$TMP" ]; then rm -rf "$TMP" 2>/dev/null || sudo rm -rf "$TMP"; fi
}

cmd_clean() {
	local d
	for d in "$TMPBASE/$PREFIX".*; do
		[ -d "$d" ] || continue
		stop_daemons "$d"
		rm -rf "$d" 2>/dev/null || sudo rm -rf "$d"
		say "removed $d"
	done
	remove_containers
	undo_alias
	say "clean"
}

# --- prerequisites and build -----------------------------------------------

prereqs() {
	[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || die "this checks the macOS arm64 build; run it on the Mac"
	[ "$(id -u)" != 0 ] || die "run as yourself, not under sudo: the script runs sudo for the daemon only"
	command -v podman >/dev/null || die "podman not found (brew install podman)"
	pool_init
	podman info >/dev/null 2>&1 || die "the podman machine is not running (podman machine start); this script never starts or stops it"
	{ command -v make >/dev/null && command -v go >/dev/null; } || die "make and go are needed to build"
	case $(podman info --format '{{.Host.Arch}}') in
	arm64 | aarch64) ARCH=arm64 ;;
	amd64 | x86_64) ARCH=amd64 ;;
	*) die "unknown podman host architecture" ;;
	esac
	podman image exists "$IMAGE" || podman pull -q "$IMAGE" >/dev/null || die "image $IMAGE is missing and could not be pulled (offline? set MACCHECK_IMAGE)"
	if use_sudo; then
		say "The Mac daemon needs root for the utun device. sudo will ask for your password now."
		sudo -v || die "sudo failed"
	fi
}

build() {
	say "== build (make build-darwin build-linux ARCH=$ARCH)"
	make -C "$ROOT" build-darwin build-linux ARCH="$ARCH" >/dev/null || die "build failed"
	LBIN=$ROOT/bin/linux-$ARCH
	for b in lochnessd lochness lochness-server; do
		[ -x "$BIN/$b" ] && [ -x "$LBIN/$b" ] || die "missing binary $b after the build"
	done
}

mktmp() {
	TMP=$(mktemp -d "$TMPBASE/$PREFIX.XXXXXX")
	chmod 700 "$TMP"
	mkdir -m 700 "$TMP/mac-state" "$TMP/peer-state"
	trap 'cleanup_run' EXIT
	trap 'say; say "interrupted"; exit 130' INT TERM
}

# --- helpers ---------------------------------------------------------------

# peer_run <extra podman run args>... -- <cmd>...: start the long-lived peer
# container, privileged: its lochnessd's router writes /proc/sys switches
# (src_valid_mark, forwarding), read-only in an unprivileged container.
peer_run() {
	podman run -d --name "$PEER" --privileged --cap-add NET_ADMIN --device /dev/net/tun \
		-v "$LBIN:/opt/lochness/bin:ro" -v "$TMP:/cfg:ro" -v "$TMP/peer-state:/state" \
		"$@" >/dev/null
}

wait_for() { # <file> <regex> <secs>
	local i=0
	while [ "$i" -lt $(($3 * 5)) ]; do
		grep -q "$2" "$1" 2>/dev/null && return 0
		sleep 0.2
		i=$((i + 1))
	done
	return 1
}

wait_for_peer_log() { # <regex> <secs>
	local i=0
	while [ "$i" -lt $(($2 * 5)) ]; do
		podman logs "$PEER" 2>&1 | grep -q "$1" && return 0
		sleep 0.2
		i=$((i + 1))
	done
	return 1
}

# start_mac_daemon <label> <daemon args>...: run the Mac lochnessd in the
# background under sudo (or as you, for userspace); its pid goes to
# $TMP/daemon.pid (written by the daemon's own shell, so it is the real pid).
start_mac_daemon() {
	local label=$1
	shift
	say "== starting the Mac daemon ($label)${SUDOTXT:-}"
	if use_sudo; then
		# shellcheck disable=SC2024 # the log is meant to be owned by you
		sudo -n sh -c 'umask 022; echo $$ >"$0"; exec "$@"' "$TMP/daemon.pid" "$BIN/lochnessd" "$@" >"$TMP/mac.log" 2>&1 &
	else
		sh -c 'echo $$ >"$0"; exec "$@"' "$TMP/daemon.pid" "$BIN/lochnessd" "$@" >"$TMP/mac.log" 2>&1 &
	fi
}

# iface_with_ip <ip>: the interfaces whose inet address is exactly <ip>.
iface_with_ip() {
	local i
	for i in $(ifconfig -l); do
		ifconfig "$i" 2>/dev/null | grep -q "inet $1 " && printf '%s ' "$i"
	done
	return 0
}

# overlay_report <ip> <expected-iface>: WARN when <ip> is also on another
# interface, and note any other interface with an address inside $POOL.
overlay_report() {
	local x others=
	for x in $(iface_with_ip "$1"); do
		[ "$x" = "${2:-}" ] || others="$others$x "
	done
	if [ -n "$others" ]; then
		warn "$1 is also on $others: the overlay and that interface overlap; routes may go the wrong way"
	fi
	pool_report "      " "${2:-}"
}

find_mac_tun() { # <ip>: the utun carrying <ip>, found by address, retry briefly
	local i=0 f
	while [ "$i" -lt 25 ]; do
		f=$(iface_with_ip "$1")
		for x in $f; do
			case $x in utun*) printf '%s' "$x"; return 0 ;; esac
		done
		sleep 0.2
		i=$((i + 1))
	done
	return 1
}

PROBE_TOKEN=lochness-maccheck-probe-$$-$RANDOM$RANDOM # this run's probe payload
PROBE_ERR=

# Each runs inside the container, so no pipe here can trip pipefail.
probe_has_token() { podman exec "$PEER" grep -qxF "$PROBE_TOKEN" /tmp/probe.log 2>/dev/null; }
# A UDP socket on $PEER_PORT, listening or (once nc has its first sender) connected.
probe_listening() { podman exec "$PEER" sh -c "netstat -aun | awk '{print \$4}' | grep -q ':$PEER_PORT\$'"; }

# probe_gone: 0 once no nc runs in the container; 1 while one does, or when
# podman exec itself fails (PROBE_ERR says so).
probe_gone() {
	local rc=0
	podman exec "$PEER" pgrep -x nc >/dev/null 2>&1 || rc=$?
	case $rc in
	0) return 1 ;;
	1) return 0 ;;
	*) PROBE_ERR="podman exec pgrep failed (exit $rc)"; return 1 ;;
	esac
}
probe_closed() { probe_gone && ! probe_listening; }

# probe_mac_source: print the address (a.b.c.d:port) at which a datagram
# from the Mac's UDP $MAC_PORT to 127.0.0.1:$PEER_PORT reaches $PEER; on
# failure say why on stderr and return 1. A busybox nc listens on
# $PEER_PORT in the container (before the peer daemon takes the port) and
# logs the source of the first datagram (it then takes data only from that
# source); the Mac sends this run's token from $MAC_PORT (free until its
# daemon starts) until the token is in the log, so a stray datagram is
# never taken for the Mac's. gvproxy keeps that mapping while it carries
# traffic, so the daemons' WireGuard packets (the same 5-tuple on the Mac)
# use it too.
probe_mac_source() {
	local line src err end=$((SECONDS + 10))
	podman exec -d "$PEER" sh -c "nc -u -l -v -p $PEER_PORT >/tmp/probe.log 2>&1" >/dev/null || { say "podman exec of the nc listener failed" >&2; return 1; }
	wait_until 10 probe_listening || { say "nc in $PEER is not listening on UDP $PEER_PORT" >&2; return 1; }
	while ! probe_has_token; do
		if ! err=$(printf '%s\n' "$PROBE_TOKEN" | nc -u -w 1 -p "$MAC_PORT" 127.0.0.1 "$PEER_PORT" 2>&1 >/dev/null); then
			say "nc on the Mac cannot send from UDP $MAC_PORT (${err:-no message}); is the port busy, e.g. a daemon left over? See lsof -nP -iUDP:$MAC_PORT, or run lab/mac-check.sh clean" >&2
			return 1
		fi
		probe_has_token && break
		if [ "$SECONDS" -ge "$end" ]; then
			line=$(podman exec "$PEER" grep -m 1 '^connect to ' /tmp/probe.log 2>/dev/null || true)
			if [ -n "$line" ]; then
				say "a datagram without this run's token reached the probe first ($line): something else sends to 127.0.0.1:$PEER_PORT" >&2
			else
				say "no datagram from the Mac reached the probe within 10 s" >&2
			fi
			return 1
		fi
		sleep 0.5
	done
	line=$(podman exec "$PEER" grep -m 1 '^connect to ' /tmp/probe.log) || { say "the probe log has the token but no 'connect to' line" >&2; return 1; }
	podman exec "$PEER" pkill -x nc >/dev/null 2>&1 || true # it may have exited already: probe_closed decides
	wait_until 10 probe_closed || { say "the nc listener did not go away${PROBE_ERR:+: $PROBE_ERR}" >&2; return 1; }
	# "connect to [::ffff:10.88.0.5]:51820 from [::ffff:192.168.127.1]:37730 (...)"
	src=$(printf '%s\n' "$line" | sed -n "s/^connect to \[[^]]*\]:$PEER_PORT from \[\(::ffff:\)\{0,1\}\([0-9][0-9.]*\)\]:\([0-9][0-9]*\) .*/\2:\3/p")
	case $src in [0-9]*.*:[0-9]*) printf '%s' "$src" ;; *) say "cannot read a source from: $line" >&2; return 1 ;; esac
}

mac_ping() { # <ip> <tries>: the Mac pings first (it must send the first handshake)
	local i=0
	while [ "$i" -lt "$2" ]; do
		ping -c 1 -t 3 "$1" >/dev/null 2>&1 && return 0
		i=$((i + 1))
	done
	return 1
}

peer_ping() { # <ip> <tries>
	local i=0
	while [ "$i" -lt "$2" ]; do
		podman exec "$PEER" ping -c 1 -W 3 "$1" >/dev/null 2>&1 && return 0
		i=$((i + 1))
	done
	return 1
}

summary() {
	say
	if [ "$FAILS" = 0 ]; then
		say "RESULT: PASS ($STEPS steps)"
		return 0
	fi
	say "RESULT: FAIL ($FAILS of $STEPS steps failed)"
	[ -f "$TMP/mac.log" ] && { say "--- Mac daemon log"; sed 's/^/    /' "$TMP/mac.log"; }
	say "--- peer container log"
	podman logs "$PEER" 2>&1 | tail -n 20 | sed 's/^/    /' || true
	return 1
}

# --- check 1: static tunnel ------------------------------------------------

cmd_static() {
	prereqs
	build
	mktmp
	local mac_key peer_key
	say "== keys"
	mac_key=$("$BIN/lochnessd" --state "$TMP/mac-state" --print-node-key)
	peer_key=$(podman run --rm -v "$LBIN:/opt/lochness/bin:ro" -v "$TMP/peer-state:/state" "$IMAGE" \
		/opt/lochness/bin/lochnessd --state /state --print-node-key)
	case $mac_key$peer_key in *nodekey:*nodekey:*) ;; *) die "could not read the node keys: '$mac_key' '$peer_key'" ;; esac
	say "   mac  $mac_key"
	say "   peer $peer_key"

	say "== overlay addresses: Mac $MAC_IP, peer $PEER_IP"
	local pre
	pre=$(iface_with_ip "$MAC_IP")$(iface_with_ip "$PEER_IP")
	if [ -n "$pre" ]; then warn "an overlay address is already on interface(s): $pre-- pick others with MACCHECK_MAC_IP / MACCHECK_PEER_IP"; fi
	if ! in_pool "$MAC_IP" || ! in_pool "$PEER_IP"; then warn "MACCHECK_MAC_IP / MACCHECK_PEER_IP are not both inside MACCHECK_POOL $POOL"; fi
	pool_report "   "

	# A static peer (no disco key) accepts WireGuard datagrams only from the
	# endpoints its file lists (connmgr drops the rest as NonCandidate;
	# roaming is off), so each side must list the address the other's
	# packets arrive from. gvproxy rewrites the source of the published port:
	# the Mac's 127.0.0.1:$MAC_PORT reaches the container as
	# 192.168.127.1:<port gvproxy picks>, and the replies come back from
	# 127.0.0.1:$PEER_PORT. probe_mac_source learns that address before the
	# peer daemon starts, and it becomes the peer's endpoint for the Mac.
	cat >"$TMP/mac.json" <<EOF
{"addresses":["$MAC_IP/32"],"listen_port":$MAC_PORT,"peers":[{"node_key":"$peer_key","allowed_ips":["$PEER_IP/32"],"endpoints":["127.0.0.1:$PEER_PORT"]}]}
EOF

	say "== starting the Linux peer ($PEER, UDP 127.0.0.1:$PEER_PORT published)"
	# The daemon starts once peer.json exists (written after the probe).
	peer_run -p "127.0.0.1:$PEER_PORT:$PEER_PORT/udp" "$IMAGE" sh -c \
		'while [ ! -f /cfg/peer.json ]; do sleep 0.2; done; exec /opt/lochness/bin/lochnessd --tun=lochness0 --state /state --static-peers=/cfg/peer.json'
	local mac_src
	if mac_src=$(probe_mac_source 2>"$TMP/probe.err"); then
		pass "the Mac's UDP $MAC_PORT reaches the peer as $mac_src (gvproxy's mapping)"
	else
		fail "probing the Mac's UDP $MAC_PORT -> 127.0.0.1:$PEER_PORT: $(cat "$TMP/probe.err")"
		summary || exit 1
	fi
	# Written whole, then renamed: the container's wait loop never sees half a file.
	cat >"$TMP/peer.json.tmp" <<EOF
{"addresses":["$PEER_IP/32"],"listen_port":$PEER_PORT,"peers":[{"node_key":"$mac_key","allowed_ips":["$MAC_IP/32"],"endpoints":["$mac_src"]}]}
EOF
	mv "$TMP/peer.json.tmp" "$TMP/peer.json"
	if wait_for_peer_log "lochnessd: up: $peer_key, UDP port $PEER_PORT" 10; then pass "peer container is up on lochness0 with $PEER_IP"; else fail "peer container did not come up"; summary || exit 1; fi

	start_mac_daemon "static, --tun=$TUN" --tun="$TUN" --state "$TMP/mac-state" --static-peers="$TMP/mac.json"
	if wait_for "$TMP/mac.log" "lochnessd: up: $mac_key, UDP port $MAC_PORT" 15; then pass "Mac lochnessd is up (--tun=$TUN)"; else fail "Mac lochnessd did not come up"; summary || exit 1; fi

	local tun=
	if use_sudo; then
		if tun=$(find_mac_tun "$MAC_IP"); then
			pass "ifconfig $tun has the overlay address $MAC_IP"
			ifconfig "$tun" | sed 's/^/      /'
		else
			fail "no utun interface has $MAC_IP"
		fi
		overlay_report "$MAC_IP" "$tun"
		if [ -n "$tun" ]; then
			local row
			row=$(netstat -rn -f inet | awk -v ip="$PEER_IP" -v t="$tun" '$1==ip || $1==ip"/32" {print}')
			say "      netstat -rn: ${row:-<no row for $PEER_IP>}"
			case $row in *"$tun"*) pass "netstat -rn routes $PEER_IP via $tun" ;; *) fail "no netstat -rn route for $PEER_IP via $tun" ;; esac
			local via
			via=$(route -n get "$PEER_IP" 2>/dev/null | awk '/interface:/{print $2}')
			if [ "$via" = "$tun" ]; then pass "route -n get $PEER_IP uses $tun"; else fail "route -n get $PEER_IP uses '${via:-none}', expected $tun"; fi
		fi
		say "== Mac pings the peer first (the Mac sends the first handshake)"
		if mac_ping "$PEER_IP" 5; then pass "Mac -> $PEER_IP ping"; else fail "Mac -> $PEER_IP ping"; fi
	else
		say "== MACCHECK_TUN=userspace: no utun, route or Mac-side ping to check; the peer pings the Mac (it sends the first handshake)"
	fi
	if peer_ping "$MAC_IP" 5; then pass "peer -> $MAC_IP ping"; else fail "peer -> $MAC_IP ping"; fi
	if grep -qi error "$TMP/mac.log"; then fail "Mac daemon logged an error"; else pass "Mac daemon log has no errors"; fi
	summary
}

# --- check 2: join through the server --------------------------------------

cmd_join() {
	prereqs
	build
	mktmp
	local url=http://127.0.0.1:$SRV_PORT sock=$TMP/lochnessd.sock grp key
	grp=$(id -gn)
	say "== starting the Linux peer + lochness-server ($PEER, TCP 127.0.0.1:$SRV_PORT and UDP $STUN_PORT published)"
	# The same ports inside and out: the relay and STUN addresses the server
	# advertises (127.0.0.1) must work from the Mac and from the container.
	peer_run -p "127.0.0.1:$SRV_PORT:$SRV_PORT" -p "127.0.0.1:$STUN_PORT:$STUN_PORT/udp" "$IMAGE" sleep 3600
	ex() { podman exec "$PEER" /opt/lochness/bin/"$1" "${@:2}"; }
	ex lochness-server init --state $SRV_STATE --ipv4-pool "$POOL" >/dev/null || { fail "lochness-server init"; summary || exit 1; }
	key=$(ex lochness-server preauthkey create --reusable --state $SRV_STATE)
	case $key in lnauth-*) ;; *) fail "unexpected pre-auth key"; summary || exit 1 ;; esac
	# serve refuses a wildcard --listen without --derp-host. 127.0.0.1 is the
	# relay for both nodes here: the Mac reaches it through the published
	# port, the peer container is the server (as in checks 3 and 4).
	podman exec -d "$PEER" sh -c "/opt/lochness/bin/lochness-server serve --state $SRV_STATE --listen 0.0.0.0:$SRV_PORT --derp-host 127.0.0.1 --stun-port $STUN_PORT >/tmp/server.log 2>&1" >/dev/null
	podman exec -d "$PEER" sh -c '/opt/lochness/bin/lochnessd --tun=lochness0 --state /state/node >/tmp/node.log 2>&1' >/dev/null
	local i=0
	while [ "$i" -lt 50 ] && ! curl -fsS "$url/key" >/dev/null 2>&1; do sleep 0.2; i=$((i + 1)); done
	if curl -fsS "$url/key" >/dev/null 2>&1; then pass "server answers on $url from the Mac"; else fail "server not reachable at $url from the Mac"; summary || exit 1; fi

	i=0
	while [ "$i" -lt 50 ] && ! podman exec "$PEER" test -S /var/run/lochnessd.sock 2>/dev/null; do sleep 0.2; i=$((i + 1)); done
	if printf '%s\n' "$key" | podman exec -i "$PEER" /opt/lochness/bin/lochness up --server "http://127.0.0.1:$SRV_PORT" --authkey - --hostname peer >"$TMP/peer-up.txt" 2>&1; then
		pass "peer joined: $(cat "$TMP/peer-up.txt")"
	else
		fail "peer lochness up: $(cat "$TMP/peer-up.txt")"
		summary || exit 1
	fi

	start_mac_daemon "join, --tun=$TUN" --tun="$TUN" --state "$TMP/mac-state" --socket "$sock" --socket-group "$grp"
	if wait_for "$TMP/mac.log" "lochnessd: listening on $sock" 15; then pass "Mac lochnessd is listening on $sock"; else fail "Mac lochnessd did not start"; summary || exit 1; fi
	local cli="$BIN/lochness --socket $sock"
	# The key goes on stdin, never on the command line.
	if printf '%s\n' "$key" | $cli up --server "$url" --authkey - --hostname mac >"$TMP/mac-up.txt" 2>&1; then pass "Mac joined: $(cat "$TMP/mac-up.txt")"; else fail "Mac lochness up: $(cat "$TMP/mac-up.txt")"; summary || exit 1; fi

	local mip pip
	mip=$($cli ip -4)
	pip=$(podman exec "$PEER" /opt/lochness/bin/lochness ip -4)
	say "== assigned overlay addresses: Mac $mip, peer $pip"
	say "   (from MACCHECK_POOL $POOL)"
	if in_pool "$mip" && in_pool "$pip"; then pass "both addresses are inside $POOL"; else fail "an assigned address is outside MACCHECK_POOL $POOL"; fi
	i=0
	while [ "$i" -lt 100 ]; do
		[ "$($cli status | awk '/^peer:/' | wc -l | tr -d ' ')" -ge 1 ] && break
		sleep 0.2
		i=$((i + 1))
	done
	say "== lochness status (Mac)"
	$cli status | sed 's/^/      /'
	if $cli status | grep -q "^peer:.*$pip"; then pass "lochness status lists the peer ($pip)"; else fail "lochness status does not list the peer $pip"; fi

	local tun=
	if use_sudo; then
		if tun=$(find_mac_tun "$mip"); then pass "ifconfig $tun has the overlay address $mip"; ifconfig "$tun" | sed 's/^/      /'; else fail "no utun interface has $mip"; fi
		overlay_report "$mip" "$tun"
		if [ -n "$tun" ]; then
			local row via
			row=$(netstat -rn -f inet | awk -v ip="$pip" '$1==ip || $1==ip"/32" {print}')
			say "      netstat -rn: ${row:-<no row for $pip>}"
			case $row in *"$tun"*) pass "netstat -rn routes $pip via $tun" ;; *) fail "no netstat -rn route for $pip via $tun" ;; esac
			via=$(route -n get "$pip" 2>/dev/null | awk '/interface:/{print $2}')
			if [ "$via" = "$tun" ]; then pass "route -n get $pip uses $tun"; else fail "route -n get $pip uses '${via:-none}', expected $tun"; fi
		fi
		say "== Mac pings the peer first"
		if mac_ping "$pip" 3; then
			pass "Mac -> $pip ping"
		else
			# The peer's advertised endpoint is its container address, which the
			# Mac cannot reach, and the relay path may not be up yet; the peer
			# dials the Mac's advertised address
			# instead (through gvproxy) and the Mac learns the peer's address
			# from that handshake.
			warn "Mac -> $pip did not answer; the peer's advertised endpoint is container-internal. Letting the peer dial the Mac first."
			if peer_ping "$mip" 3; then pass "peer -> $mip ping (peer sent the first handshake)"; else fail "peer -> $mip ping"; fi
			if mac_ping "$pip" 3; then pass "Mac -> $pip ping after the peer's handshake"; else fail "Mac -> $pip ping"; fi
		fi
	else
		say "== MACCHECK_TUN=userspace: no utun, route or Mac-side ping to check; the peer pings the Mac"
		if peer_ping "$mip" 5; then pass "peer -> $mip ping"; else fail "peer -> $mip ping"; fi
	fi
	# The peer's advertised endpoint is unreachable from the Mac, so the daemon
	# may log failed sends before the peer's handshake arrives: not a failure.
	if grep -qi 'error' "$TMP/mac.log"; then warn "Mac daemon log mentions an error (shown below if the run failed)"; else pass "Mac daemon log has no errors"; fi
	if grep -qF "$key" "$TMP/mac.log"; then fail "pre-auth key found in the Mac daemon log"; else pass "pre-auth key is not in the Mac daemon log"; fi
	summary
}

# --- checks 3 and 4: DERP then direct, and roaming --------------------------
# Both run the join topology with the relay advertised: the server's DERP
# host is 127.0.0.1, which the Mac reaches through the published port and
# the peer container reaches as itself, so both nodes use one relay.

pex() { podman exec "$PEER" /opt/lochness/bin/"$1" "${@:2}"; }

# wait_until <secs> <cmd>...: run <cmd> every half second until it succeeds
# or the deadline passes (never a fixed sleep for correctness).
wait_until() {
	local end=$((SECONDS + $1))
	shift
	while :; do
		"$@" && return 0
		[ "$SECONDS" -ge "$end" ] && return 1
		sleep 0.5
	done
}

# stack_peer: the container with lochness-server (advertising its DERP relay
# and STUN) and a peer node, joined. Sets URL SOCK KEY.
stack_peer() {
	URL=http://127.0.0.1:$SRV_PORT SOCK=$TMP/lochnessd.sock
	say "== starting the Linux peer + lochness-server ($PEER, TCP 127.0.0.1:$SRV_PORT and UDP $STUN_PORT published, DERP relay on)"
	peer_run -p "127.0.0.1:$SRV_PORT:$SRV_PORT" -p "127.0.0.1:$STUN_PORT:$STUN_PORT/udp" "$IMAGE" sleep 3600
	pex lochness-server init --state $SRV_STATE --ipv4-pool "$POOL" >/dev/null || { fail "lochness-server init"; summary || exit 1; }
	KEY=$(pex lochness-server preauthkey create --reusable --state $SRV_STATE)
	case $KEY in lnauth-*) ;; *) fail "unexpected pre-auth key"; summary || exit 1 ;; esac
	podman exec -d "$PEER" sh -c "/opt/lochness/bin/lochness-server serve --state $SRV_STATE --listen 0.0.0.0:$SRV_PORT --derp-host 127.0.0.1 --stun-port $STUN_PORT >/tmp/server.log 2>&1" >/dev/null
	podman exec -d "$PEER" sh -c '/opt/lochness/bin/lochnessd --tun=lochness0 --state /state/node >/tmp/node.log 2>&1' >/dev/null
	if wait_until 10 curl -fsS "$URL/key" >/dev/null 2>&1; then pass "server answers on $URL from the Mac"; else fail "server not reachable at $URL from the Mac"; summary || exit 1; fi
	wait_until 10 podman exec "$PEER" test -S /var/run/lochnessd.sock || true
	if printf '%s\n' "$KEY" | podman exec -i "$PEER" /opt/lochness/bin/lochness up --server "http://127.0.0.1:$SRV_PORT" --authkey - --hostname peer >"$TMP/peer-up.txt" 2>&1; then
		pass "peer joined: $(cat "$TMP/peer-up.txt")"
	else
		fail "peer lochness up: $(cat "$TMP/peer-up.txt")"
		summary || exit 1
	fi
}

# stack_mac <label> [daemon flags]...: the Mac daemon joins the same
# server. Sets CLI MIP PIP.
stack_mac() {
	start_mac_daemon "$1, --tun=$TUN" --tun="$TUN" --state "$TMP/mac-state" --socket "$SOCK" --socket-group "$(id -gn)" "${@:2}"
	if wait_for "$TMP/mac.log" "lochnessd: listening on $SOCK" 15; then pass "Mac lochnessd is listening on $SOCK"; else fail "Mac lochnessd did not start"; summary || exit 1; fi
	CLI="$BIN/lochness --socket $SOCK"
	if printf '%s\n' "$KEY" | $CLI up --server "$URL" --authkey - --hostname mac >"$TMP/mac-up.txt" 2>&1; then pass "Mac joined: $(cat "$TMP/mac-up.txt")"; else fail "Mac lochness up: $(cat "$TMP/mac-up.txt")"; summary || exit 1; fi
	MIP=$($CLI ip -4)
	PIP=$(pex lochness ip -4)
	say "== assigned overlay addresses: Mac $MIP, peer $PIP"
	if wait_until 20 mac_peer_listed; then pass "lochness status lists the peer ($PIP)"; else fail "lochness status does not list the peer $PIP"; summary || exit 1; fi
}

mac_peer_listed() { $CLI status | grep -q "^peer:.*$PIP"; }

# The peer line of `lochness status` ends in: pong=<age|-> path endpoint.
mac_pong() { { $CLI status || true; } | awk '$1=="peer:" {print $(NF-2); exit}'; }
mac_path() { { $CLI status || true; } | awk '$1=="peer:" {print $(NF-1); exit}'; }
path_is() { case $(mac_path) in "$1"*) return 0 ;; *) return 1 ;; esac; }
pong_set() { case $(mac_pong) in pong=- | "") return 1 ;; pong=*) return 0 ;; *) return 1 ;; esac; }
show_status() { say "== lochness status (Mac): $1"; { $CLI status || true; } | sed 's/^/      /'; }

# overlay_ok: one ping over the overlay. The Mac pings the peer; without a
# utun (MACCHECK_TUN=userspace) the peer pings the Mac instead.
overlay_ok() {
	if use_sudo; then ping -c 1 -t 3 "$PIP" >/dev/null 2>&1; else podman exec "$PEER" ping -c 1 -W 3 "$MIP" >/dev/null 2>&1; fi
}

# block_direct / unblock_direct: blackhole routes INSIDE the peer container
# for each of the Mac's IPv4 addresses, so the peer cannot send the Mac a
# direct UDP packet. The Mac's own firewall and routes are never touched,
# and the routes vanish with the container.
mac_addrs() { ifconfig | awk '$1=="inet" && $2 !~ /^127\./ {print $2}' | sort -u; }

block_direct() {
	local a n=0 bad=0
	: >"$TMP/blocked"
	for a in $(mac_addrs); do
		if podman exec "$PEER" ip route add blackhole "$a/32"; then echo "$a" >>"$TMP/blocked"; n=$((n + 1)); else bad=$((bad + 1)); fi
	done
	[ "$n" -gt 0 ] && [ "$bad" = 0 ] || { fail "blocking the Mac's addresses: $n added, $bad failed"; summary || exit 1; }
	pass "peer container blackholes $n Mac address(es): $(tr '\n' ' ' <"$TMP/blocked")"
}

unblock_direct() {
	local a
	while read -r a; do podman exec "$PEER" ip route del blackhole "$a/32" || warn "could not remove blackhole $a"; done <"$TMP/blocked"
	: >"$TMP/blocked"
}

cmd_derp_direct() {
	prereqs
	build
	mktmp
	stack_peer
	say "== forcing the DERP relay: the peer container cannot reach the Mac's addresses directly"
	block_direct
	stack_mac "derp-direct"
	if wait_until 30 overlay_ok; then pass "overlay ping works while direct UDP is blocked (over DERP)"; else fail "no overlay ping while direct UDP is blocked"; fi
	if wait_until 30 path_is "derp("; then pass "path is $(mac_path) (the relay)"; else fail "path never became derp(...): '$(mac_path)'"; fi
	show_status "relay"
	local i=0
	while [ "$i" -lt 5 ] && path_is "derp("; do sleep 1; i=$((i + 1)); done
	if [ "$i" -ge 5 ] && path_is "derp("; then pass "path stays $(mac_path) for 5 s while blocked"; else fail "path left the relay while blocked: $(mac_path) (the block did not hold)"; fi

	say "== unblocking: the peer can reach the Mac again; waiting up to $DIRECT_SECS s for a direct path"
	unblock_direct
	local t0=$SECONDS
	if wait_until "$DIRECT_SECS" path_is "direct("; then pass "path moved to $(mac_path) after $((SECONDS - t0)) s"; else fail "path still '$(mac_path)' $DIRECT_SECS s after unblocking"; fi
	if wait_until 20 pong_set; then pass "last pong shown: $(mac_pong)"; else fail "pong column is empty ($(mac_pong))"; fi
	show_status "direct"
	say "      peer's own view:"
	pex lochness status | sed 's/^/      /' || true
	if wait_until 10 overlay_ok; then pass "overlay ping works on the direct path"; else fail "overlay ping failed on the direct path"; fi
	if grep -qF "$KEY" "$TMP/mac.log"; then fail "pre-auth key found in the Mac daemon log"; else pass "pre-auth key is not in the Mac daemon log"; fi
	summary
}

link_changes() { grep -c 'link change:' "$TMP/mac.log" || true; }
link_changed() { [ "$(link_changes)" -gt "$1" ]; }

# roam_step <what> <change-cmd>...: run the change (or, in manual mode, wait
# for you to make it), see the daemon log a link change, time the recovery.
roam_step() {
	local what=$1 before wait=$ROAM_SECS t0
	shift
	before=$(link_changes)
	if [ "$ROAM" = manual ]; then
		wait=$((ROAM_SECS * 4))
		say
		say ">>> ACTION NEEDED: $what"
		say ">>> You have $wait s. The script continues by itself when the daemon sees the change."
	else
		say "== $what"
		"$@" || { fail "$what: command failed"; return 0; }
	fi
	t0=$SECONDS
	if wait_until "$wait" link_changed "$before"; then pass "daemon logged a link change after $((SECONDS - t0)) s: $(grep 'link change:' "$TMP/mac.log" | tail -n 1)"; else fail "no 'link change:' in the daemon log within $wait s"; return 0; fi
	t0=$SECONDS
	if wait_until "$ROAM_SECS" overlay_ok; then pass "overlay ping recovered $((SECONDS - t0)) s after the change was noticed"; else fail "overlay ping did not recover within $ROAM_SECS s"; fi
	if wait_until "$ROAM_SECS" pong_set; then pass "path after: $(mac_path), $(mac_pong)"; else fail "no pong after the change (path '$(mac_path)')"; fi
	show_status "after: $what"
}

cmd_roam() {
	case $ROAM in alias | manual) ;; *) die "MACCHECK_ROAM must be alias or manual, not '$ROAM'" ;; esac
	prereqs
	if [ "$ROAM" = alias ]; then
		[ -z "$(iface_with_ip "$ALIAS_IP")" ] || die "$ALIAS_IP is already on an interface; pick another with MACCHECK_ALIAS_IP"
		use_sudo || { say "alias mode runs 'sudo ifconfig lo0 alias': sudo will ask for your password now."; sudo -v || die "sudo failed"; }
	fi
	build
	mktmp
	stack_peer
	stack_mac "roam"
	if wait_until 30 overlay_ok; then pass "overlay ping works before the change"; else fail "no overlay ping before the change"; summary || exit 1; fi
	if wait_until 20 pong_set; then pass "before: $(mac_path), $(mac_pong)"; else warn "no pong before the change (path '$(mac_path)')"; fi
	show_status "before"
	if [ "$ROAM" = alias ]; then
		ALIAS_ADDED=1
		roam_step "adding alias $ALIAS_IP to lo0 (a new address: the link monitor must notice)" sudo ifconfig lo0 alias "$ALIAS_IP" netmask 255.255.255.255
		roam_step "removing alias $ALIAS_IP from lo0 (the address goes away)" sudo ifconfig lo0 -alias "$ALIAS_IP"
	else
		roam_step "switch the Mac to another Wi-Fi network, or turn Wi-Fi off and on (System Settings > Wi-Fi)" true
	fi
	if grep -q 'rebinding after a link change:' "$TMP/mac.log"; then fail "the daemon logged a failed rebind"; else pass "no failed rebind in the daemon log"; fi
	if grep -qF "$KEY" "$TMP/mac.log"; then fail "pre-auth key found in the Mac daemon log"; else pass "pre-auth key is not in the Mac daemon log"; fi
	summary
}

# --- check 5: in-tunnel TCP on the utun (plan 8 phase 1) ---------------------
# The Mac daemon runs the lab echo on in-tunnel :22 (--lab-echo-port 22
# --lab-echo-conns 2), opened 20 s after it starts (--lab-echo-delay), on a
# joined, idle tunnel: its replies leave through the packet filter's
# outbound injection, which on the utun runs only while the listener or a
# connection exists, so opening it must wake the TUN read parked in the
# utun (a past read deadline): the listening line must count one wake and
# no failure. The peer then sends 10 MiB to the Mac's overlay :22 twice
# (busybox nc half-closes and reads to the end) and must get it back
# intact; the second connection closes the listener under it. After that
# the Mac's overlay :22 is the OS's again: refused, or Remote Login's
# sshd, but never the echo.
cmd_intunnel() {
	prereqs
	build
	mktmp
	stack_peer
	stack_mac "intunnel" --lab-echo-port 22 --lab-echo-conns 2 --lab-echo-delay 20s
	if wait_until 30 overlay_ok; then pass "overlay ping works"; else fail "no overlay ping"; summary || exit 1; fi
	if wait_for "$TMP/mac.log" "lab echo: listening on in-tunnel port 22" 40; then pass "the Mac's in-tunnel echo listens on :22"; else fail "no in-tunnel echo listener in the Mac daemon log"; summary || exit 1; fi
	local line
	line=$(grep -m 1 "lab echo: listening on in-tunnel port 22" "$TMP/mac.log")
	if use_sudo; then
		case $line in
		*"(TUN reads woken "[1-9]*", wake failures 0)") pass "opening the listener woke the utun's parked read: ${line#*port 22 }" ;;
		*) fail "opening the listener did not wake the utun's read (replies would wait for the Mac's next packet): $line" ;;
		esac
	else
		say "      MACCHECK_TUN=userspace pumps all the time, no wake to check: ${line#*port 22 }"
	fi
	podman exec "$PEER" sh -c 'head -c 10485760 /dev/urandom >/tmp/blob' || { fail "making the 10 MiB blob in $PEER"; summary || exit 1; }
	local want got n t0
	want=$(podman exec "$PEER" sh -c 'sha256sum </tmp/blob' | cut -d' ' -f1)
	for n in 1 2; do
		t0=$SECONDS
		got=$(podman exec "$PEER" sh -c "nc -w 30 $MIP 22 </tmp/blob | sha256sum" | cut -d' ' -f1)
		if [ "$got" = "$want" ]; then pass "connection $n: 10 MiB echoed intact through the Mac's in-tunnel :22 in $((SECONDS - t0)) s"; else fail "connection $n: the echo came back as '$got', want $want"; fi
	done
	if wait_for "$TMP/mac.log" "lab echo: connection 1 from $PIP:" 5; then pass "the Mac logged the peer's exact overlay source $PIP"; else fail "the Mac did not log $PIP as the echo's source"; fi
	if wait_for "$TMP/mac.log" "lab echo: listener closed after 2 connections" 5; then pass "the echo's listener closed after 2 connections"; else fail "the echo's listener did not close"; fi
	got=$(podman exec "$PEER" sh -c "echo lochness-probe | nc -w 5 $MIP 22" 2>/dev/null || true)
	case $got in
	lochness-probe) fail "after the listener closed, the Mac's overlay :22 still echoes" ;;
	*) pass "after the listener closed, the Mac's overlay :22 is the OS's (${got:-refused or silent})" ;;
	esac
	if grep -qF "$KEY" "$TMP/mac.log"; then fail "pre-auth key found in the Mac daemon log"; else pass "pre-auth key is not in the Mac daemon log"; fi
	summary
}

case ${1:-} in
static) shift; [ $# = 0 ] || usage; cmd_static ;;
join) shift; [ $# = 0 ] || usage; cmd_join ;;
derp-direct) shift; [ $# = 0 ] || usage; cmd_derp_direct ;;
roam) shift; [ $# = 0 ] || usage; cmd_roam ;;
intunnel) shift; [ $# = 0 ] || usage; cmd_intunnel ;;
clean) shift; [ $# = 0 ] || usage; cmd_clean ;;
*) usage ;;
esac
