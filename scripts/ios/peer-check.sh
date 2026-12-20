#!/usr/bin/env bash
# scripts/ios/peer-check.sh [--dry-run] OVERLAY-IP: run on the Mac or a
# Linux node that is in the same lochness network as the phone (M-7.2,
# docs/ios.md). Checks that `lochness status` lists a peer with
# OVERLAY-IP and that `ping -c 5 OVERLAY-IP` gets replies, then prints a
# PASS/FAIL table. --dry-run prints the two commands and runs nothing.
# Exit 0 = both PASS, 1 = a check failed, 2 = usage.
#
# Environment: LOCHNESS (the lochness CLI, default `lochness`),
# PEERCHECK_PING (the ping binary; default ping, or ping6 for an IPv6
# address on macOS).
set -u
usage() {
	echo "usage: peer-check.sh [--dry-run] OVERLAY-IP" >&2
	exit 2
}
dry=
if [ "${1:-}" = --dry-run ]; then
	dry=1
	shift
fi
[ $# = 1 ] || usage
ip=$1
[[ $ip =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ || $ip =~ ^[0-9a-fA-F]*:[0-9a-fA-F:]+$ ]] || {
	echo "peer-check: '$ip' is not an IP address" >&2
	usage
}
ping=${PEERCHECK_PING:-ping}
if [ -z "${PEERCHECK_PING:-}" ] && [[ $ip == *:* ]] && [ "$(uname -s)" = Darwin ]; then
	ping=ping6
fi
status_cmd=("${LOCHNESS:-lochness}" status)
ping_cmd=("$ping" -c 5 "$ip")

if [ -n "$dry" ]; then
	echo "${status_cmd[*]}"
	echo "${ping_cmd[*]}"
	exit 0
fi

# The phone's address as a whole token of a peer line (100.64.0.9 never
# matches 100.64.0.90), with or without its prefix length.
pat="^peer:.*[[:space:],]${ip//./\\.}(/[0-9]+)?([[:space:],]|$)"
if out=$("${status_cmd[@]}" 2>&1) && grep -Eq "$pat" <<<"$out"; then
	listed=PASS
else
	listed=FAIL
	echo "peer-check: ${status_cmd[*]} does not list a peer with $ip:" >&2
	echo "$out" >&2
fi
if "${ping_cmd[@]}" >&2; then
	pinged=PASS
else
	pinged=FAIL
fi
printf '%-40s %s\n' check result "${status_cmd[*]} lists $ip" "$listed" "${ping_cmd[*]}" "$pinged"
[ "$listed$pinged" = PASSPASS ]
