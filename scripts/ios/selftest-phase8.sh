# scripts/ios/selftest-phase8.sh: the roaming and soak checks of
# `make ios-selftest` (plan 4 phase 8), sourced by selftest.sh after
# selftest-phase7.sh, with its HERE, ROOT, tmp, FAKE_LOG, ok and bad.
# lab/scenarios/ios-derp-peer.sh runs from a temp copy against a stub
# podman (testdata/fake-podman), so no container starts.
# shellcheck shell=bash
# The variables above come from selftest.sh; ok and bad always return 0,
# so `check && ok ... || bad ...` is an if-else.
# shellcheck disable=SC2154,SC2015

# --- ios-derp-peer.sh (DW-8.3).
peer=$tmp/iosderp
mkdir -p "$peer/lab/scenarios" "$peer/lab/lib" "$peer/bin/linux-arm64"
cp "$ROOT/lab/scenarios/ios-derp-peer.sh" "$peer/lab/scenarios/"
for b in lochnessd lochness; do printf '#!/bin/sh\nexit 0\n' >"$peer/bin/linux-arm64/$b" && chmod +x "$peer/bin/linux-arm64/$b"; done
keyfile=$tmp/iosderp-authkey
(umask 077 && echo "$FAKE_AUTH_KEY" >"$keyfile")
export FAKE_STATE_FILE=$tmp/iosderp-state FAKE_STDIN=$tmp/iosderp-stdin

# iosderp <want-exit> <output-substring> <env>... -- <args>...: one run;
# stdout and stderr together in $tmp/iosderp-out.
iosderp() {
	local want=$1 grepfor=$2 got envs=()
	shift 2
	while [ "$1" != -- ]; do envs+=("$1") && shift; done
	shift
	: >"$FAKE_LOG"
	rm -f "$FAKE_STATE_FILE" "$FAKE_STATE_FILE.n" "$FAKE_STDIN"
	env IOSDERP_WAIT=1 ${envs[@]+"${envs[@]}"} LOCHNESS_PODMAN="$HERE/testdata/fake-podman" IOSDERP_NO_BUILD=1 IOSDERP_IMAGE=fake/image IOSDERP_SLEEP=: \
		"$peer/lab/scenarios/ios-derp-peer.sh" "$@" >"$tmp/iosderp-out" 2>&1
	got=$?
	if [ "$got" = "$want" ] && [[ $(cat "$tmp/iosderp-out") == *"$grepfor"* ]]; then
		ok "ios-derp-peer.sh $* exit $got with '$grepfor'"
	else
		bad "ios-derp-peer.sh $* (${envs[*]}): exit $got, want $want with '$grepfor'; output:"
		cat "$tmp/iosderp-out"
	fi
}
# only_own: every podman call that names a container names ours, none is
# `podman machine`, and the auth key is in no argument or output.
only_own() {
	local stray
	stray=$(grep -Ev '^podman (info|image exists fake/image)( |$)' "$FAKE_LOG" | grep -v 'lochness-iosderp' || true)
	if [ -z "$stray" ] && ! grep -q '^podman machine' "$FAKE_LOG" && ! grep -qF "$FAKE_AUTH_KEY" "$FAKE_LOG" "$tmp/iosderp-out"; then
		ok "ios-derp-peer.sh $1: only its own container, no podman machine call, auth key in no argument or output"
	else
		bad "ios-derp-peer.sh $1: stray calls '$stray' or the auth key leaked; calls: $(tr '\n' ';' <"$FAKE_LOG")"
	fi
}

iosderp 0 "peer path kinds:" -- --check --server http://192.0.2.1:8080 --authkey-file "$keyfile"
grep -q "^node key: nodekey:abab" "$tmp/iosderp-out" && grep -q "iphone	derp	(derp(900))" "$tmp/iosderp-out" &&
	ok "--check prints the node key and the peer's path kind" || bad "--check output: $(cat "$tmp/iosderp-out")"
[ "$(cat "$FAKE_STDIN" 2>/dev/null)" = "$FAKE_AUTH_KEY" ] && ok "--check: the auth key went to lochness up on stdin" || bad "--check: stdin of lochness up was '$(cat "$FAKE_STDIN" 2>/dev/null)'"
grep -q '^podman run -d --name lochness-iosderp --label lochness-iosderp=1 --cap-add NET_ADMIN --device /dev/net/tun ' "$FAKE_LOG" &&
	[ "$(tail -n 1 "$FAKE_LOG")" = "podman rm -f lochness-iosderp" ] &&
	ok "--check: one labelled container, removed at the end" || bad "--check calls: $(tr '\n' ';' <"$FAKE_LOG")"
only_own --check

iosderp 1 "the UDP block did not hold" FAKE_PATH='direct(192.168.1.5:41641)' -- --check --server http://192.0.2.1:8080 --authkey-file "$keyfile"
[ "$(tail -n 1 "$FAKE_LOG")" = "podman rm -f lochness-iosderp" ] && ok "--check with a direct path: fails, container removed" || bad "direct path calls: $(tr '\n' ';' <"$FAKE_LOG")"

# A path still "none" (core.PathNone) is waited for: none, none, then derp.
iosderp 0 "iphone	derp	(derp(900))" FAKE_PATHS='none none derp(900)' IOSDERP_WAIT=5 -- --check --server http://192.0.2.1:8080 --authkey-file "$keyfile"
[ "$(grep -c 'lochness status' "$FAKE_LOG")" = 3 ] && ok "--check polled the status until the path left none (3 reads)" || bad "--check status reads: $(grep -c 'lochness status' "$FAKE_LOG")"
iosderp 1 "no peer on derp after 2 s" FAKE_PATHS='none' IOSDERP_WAIT=2 -- --check --server http://192.0.2.1:8080 --authkey-file "$keyfile"
[ "$(grep -c 'lochness status' "$FAKE_LOG")" = 3 ] && [ "$(tail -n 1 "$FAKE_LOG")" = "podman rm -f lochness-iosderp" ] &&
	ok "--check with no derp path by the deadline: fails after WAIT+1 reads, container removed" || bad "no-derp calls: $(tr '\n' ';' <"$FAKE_LOG")"
iosderp 0 "iphone	none	(none)" FAKE_PATHS='none' IOSDERP_WAIT=1 -- --up --server http://192.0.2.1:8080 --authkey-file "$keyfile"

iosderp 0 "left running as lochness-iosderp" -- --up --server http://192.0.2.1:8080 --authkey-file - <"$keyfile"
! grep -q '^podman rm' "$FAKE_LOG" && [ "$(cat "$FAKE_STDIN" 2>/dev/null)" = "$FAKE_AUTH_KEY" ] &&
	ok "--up with the key on stdin: left running" || bad "--up calls: $(tr '\n' ';' <"$FAKE_LOG")"
only_own --up

iosderp 3 "never starts or stops it" FAKE_INFO_RC=125 -- --check --server http://192.0.2.1:8080 --authkey-file "$keyfile"
[ "$(cat "$FAKE_LOG")" = "podman info" ] && ok "podman down: exit 3 after podman info only" || bad "podman down calls: $(tr '\n' ';' <"$FAKE_LOG")"

iosderp 1 "is not this script's" FAKE_STATE=foreign -- --down
! grep -q '^podman rm' "$FAKE_LOG" && ok "--down leaves a foreign container of the same name alone" || bad "--down removed a foreign container"
iosderp 1 "is not this script's" FAKE_STATE=foreign -- --check --server http://192.0.2.1:8080 --authkey-file "$keyfile"
! grep -q '^podman \(rm\|run\)' "$FAKE_LOG" && ok "--check refuses to replace a foreign container" || bad "--check over a foreign container: $(tr '\n' ';' <"$FAKE_LOG")"
iosderp 0 "removed container lochness-iosderp" FAKE_STATE=ours -- --down
iosderp 0 "flap 2/2: up" FAKE_STATE=ours -- --flap 1 2
[ "$(grep -c 'lochness down' "$FAKE_LOG")" = 2 ] && [ "$(grep -c 'lochness up --hostname ios-derp-peer$' "$FAKE_LOG")" = 2 ] &&
	ok "--flap 1 2: two downs, two ups keeping the hostname" || bad "--flap calls: $(tr '\n' ';' <"$FAKE_LOG")"
iosderp 2 "usage" FAKE_STATE=ours -- --flap 0 2
iosderp 2 "Host side" -- --check --server http://192.0.2.1:8080
iosderp 2 "Host side" --
iosderp 2 "must start with lochness-iosderp" IOSDERP_NAME=other -- --down
[ ! -s "$FAKE_LOG" ] && ok "a foreign IOSDERP_NAME runs no podman command" || bad "IOSDERP_NAME=other: $(tr '\n' ';' <"$FAKE_LOG")"

bash -n "$ROOT/lab/scenarios/ios-derp-peer.sh" && ok "bash -n lab/scenarios/ios-derp-peer.sh" || bad "bash -n lab/scenarios/ios-derp-peer.sh"
if command -v shellcheck >/dev/null 2>&1; then
	(cd "$ROOT" && shellcheck -x -P SCRIPTDIR/../.. lab/scenarios/ios-derp-peer.sh && shellcheck -x scripts/ios/*.sh scripts/ios/testdata/fake-podman) >"$tmp/sc" 2>&1 &&
		ok "shellcheck lab/scenarios/ios-derp-peer.sh, scripts/ios/*.sh, fake-podman" || { bad "shellcheck:"; cat "$tmp/sc"; }
else
	echo "skip  shellcheck not installed"
fi
