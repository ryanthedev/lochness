#!/usr/bin/env bash
# scripts/ios/selftest.sh (`make ios-selftest`): host-side checks of
# scripts/ios/simtest.sh and scripts/ios/heap.sh against a stub devicepool,
# a stub `xcrun simctl` and a stub fixture (testdata/), so no simulator is
# leased, and of scripts/ios/ios-profile.sh
# on a fixture module. It builds the real nebridge simulator test binary,
# so it needs Xcode. Exit 0 = pass.
# ok and bad always return 0, so `check && ok ... || bad ...` is an if-else.
# shellcheck disable=SC2015
set -u
HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/../.." && pwd -P)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/lochness-ios-selftest.XXXXXX") && tmp=$(cd "$tmp" && pwd -P) || exit 1
trap 'rm -rf "$tmp"' EXIT
# FAKE_AUTH_KEY: the fake fixture's pre-auth key; heap.sh must never print it.
FAKE_AUTH_KEY=lnauth-0123456789abcdef-$(printf 'ab%.0s' {1..32})
export FAKE_AUTH_KEY
export FAKE_LOG=$tmp/calls DEVICEPOOL=$HERE/testdata/fake-devicepool SIMTEST_XCRUN=$HERE/testdata/fake-xcrun HEAP_XCRUN=$HERE/testdata/fake-xcrun
failed=0
ok() { echo "ok    $*"; }
bad() {
	echo "FAIL  $*"
	failed=1
}

# simtest <want-exit> <stderr-substring> <env>...: one simtest.sh run with
# SIMTEST_OUT in $tmp; leaves its stderr in $tmp/err.
simtest() {
	local want=$1 grepfor=$2 got
	shift 2
	: >"$FAKE_LOG"
	rm -f "$tmp/out"
	env "$@" SIMTEST_OUT="$tmp/out" "$HERE/simtest.sh" 2>"$tmp/err" >/dev/null
	got=$?
	if [ "$got" = "$want" ] && [[ $(cat "$tmp/err") == *"$grepfor"* ]]; then
		ok "simtest.sh exit $got with '$grepfor' ($*)"
	else
		bad "simtest.sh ($*): exit $got, want $want with '$grepfor'; stderr:"
		cat "$tmp/err"
	fi
}
released() { grep -qx "devicepool release 0000AAAA-BBBB-CCCC-DDDD-EEEEFFFF0000" "$FAKE_LOG"; }

for rc in 69 70; do
	simtest 75 "pool busy, retry later (devicepool lease sim exit $rc)" FAKE_LEASE_RC=$rc
	if [ ! -e "$tmp/out" ] && ! grep -q "release\|spawn" "$FAKE_LOG"; then
		ok "pool busy ($rc): no profile, no spawn, no release"
	else
		bad "pool busy ($rc): profile $(ls "$tmp/out" 2>&1), calls: $(tr '\n' ';' <"$FAKE_LOG")"
	fi
done

simtest 1 "devicepool lease sim exit 1" FAKE_LEASE_RC=1
[ ! -e "$tmp/out" ] && ! released && ok "lease failure: no profile, no release" || bad "lease failure left $(tr '\n' ';' <"$FAKE_LOG")"

simtest 1 "FAIL: ./internal/node/nebridge on simulator 0000AAAA-BBBB-CCCC-DDDD-EEEEFFFF0000 (exit 3)" FAKE_SPAWN_RC=3
[ ! -e "$tmp/out" ] && released && ok "failing tests: lease released, no profile" || bad "failing tests: profile $(ls "$tmp/out" 2>&1), calls $(tr '\n' ';' <"$FAKE_LOG")"

simtest 1 "devicepool release 0000AAAA-BBBB-CCCC-DDDD-EEEEFFFF0000 failed" FAKE_RELEASE_RC=1

simtest 0 "released simulator 0000AAAA-BBBB-CCCC-DDDD-EEEEFFFF0000" SIMTEST_ARGS="-test.run=X -test.v"
if released && [ "$(cat "$tmp/out" 2>/dev/null)" = "$(printf 'mode: set\nexample.com/m/x.go:1.1,2.2 1 1')" ] &&
	grep -q "simctl spawn 0000AAAA-BBBB-CCCC-DDDD-EEEEFFFF0000 [^ ]*/0/nebridge.test -test.coverprofile=[^ ]*/0/cover.out -test.run=X -test.v" "$FAKE_LOG"; then
	ok "pass: profile merged, extra args passed, lease released"
else
	bad "pass: profile '$(cat "$tmp/out" 2>&1)', calls $(tr '\n' ';' <"$FAKE_LOG")"
fi

# Two packages sharing a basename get two binaries and two profiles.
simtest 0 "ok github.com/ryanthedev/lochness/internal/node/nebridge" \
	SIMTEST_PKGS="./internal/node/nebridge github.com/ryanthedev/lochness/internal/node/nebridge"
spawned=$(grep -o "simctl spawn [^ ]* [^ ]*" "$FAKE_LOG" | awk '{print $4}' | sort -u | wc -l | tr -d ' ')
if [ "$spawned" = 2 ] && [ "$(grep -c x.go "$tmp/out" 2>/dev/null)" = 2 ]; then
	ok "same basename: 2 binaries spawned, 2 profiles merged"
else
	bad "same basename: $spawned distinct binaries, profile '$(cat "$tmp/out" 2>&1)', calls $(tr '\n' ';' <"$FAKE_LOG")"
fi

# ios-profile.sh on a fixture module.
fx=$tmp/fx
mkdir -p "$fx/cmd/lochness-ios" "$fx/internal/node/nebridge" "$fx/bin"
printf 'module example.com/fx\n\n%s\n' "$(grep -m1 '^go ' "$ROOT/go.mod")" >"$fx/go.mod"
: >"$fx/go.sum"
printf 'package main\n\nimport _ "example.com/fx/internal/node/nebridge"\n\nfunc main() {}\n' >"$fx/cmd/lochness-ios/main.go"
printf 'package nebridge\n' >"$fx/internal/node/nebridge/n.go"
printf 'package nebridge\n' >"$fx/internal/node/nebridge/n_test.go"
find "$fx" -type f -exec touch -t 202001010000 {} +
prof=$fx/bin/cover-ios.out

# profile <want-exit> <want-stdout> <stderr-substring>
profile() {
	local out got
	out=$(IOS_PROFILE_ROOT=$fx "$HERE/ios-profile.sh" 2>"$tmp/err")
	got=$?
	if [ "$got" = "$1" ] && [ "$out" = "$2" ] && [[ $(cat "$tmp/err") == *"$3"* ]]; then
		ok "ios-profile.sh exit $got, stdout '$out', stderr has '$3'"
	else
		bad "ios-profile.sh: exit $got stdout '$out', want $1 '$2' with '$3'; stderr:"
		cat "$tmp/err"
	fi
}

profile 0 "" ""                                     # no iOS-only file, no profile: not needed
touch -t 202001020000 "$prof"
profile 0 "$prof" ""                                # fresh
touch -t 202001030000 "$fx/internal/node/nebridge/n_test.go"
profile 0 "" "not merging $prof: internal/node/nebridge/n_test.go is newer than it"
printf 'package nebridge\n' >"$fx/internal/node/nebridge/x_ios.go"
touch -t 202001010000 "$fx/internal/node/nebridge/x_ios.go"
profile 1 "" "stale iOS profile: run make cover-ios (internal/node/nebridge/n_test.go is newer than it; iOS-only files: internal/node/nebridge/x_ios.go"
rm "$prof"
profile 1 "" "stale iOS profile: run make cover-ios (no $prof"
touch -t 202001040000 "$prof"
profile 0 "$prof" ""                                # fresh with an iOS-only file
touch -t 202001050000 "$fx/go.sum"
profile 1 "" "go.sum is newer than it"
touch -t 202001060000 "$prof"
printf 'package nebridge\n\nimport _ "example.com/missing"\n' >"$fx/internal/node/nebridge/y.go"
profile 2 "" "ios-profile: go list of the iOS graph failed"

# A test package with only iOS files (build-excluded for darwin) is listed,
# not a go list failure: a separate fixture, so the staged mtimes above
# stay as they are.
fx=$tmp/fx-iosonly
mkdir -p "$fx/cmd/lochness-ios" "$fx/internal/node/nebridge" "$fx/bin"
cp "$tmp/fx/go.mod" "$tmp/fx/go.sum" "$fx/"
cp "$tmp/fx/cmd/lochness-ios/main.go" "$fx/cmd/lochness-ios/"
printf '//go:build ios\n\npackage nebridge\n' >"$fx/internal/node/nebridge/n_ios.go"
printf '//go:build ios\n\npackage nebridge\n' >"$fx/internal/node/nebridge/n_ios_test.go"
find "$fx" -type f -exec touch -t 202001010000 {} +
prof=$fx/bin/cover-ios.out
profile 1 "" "stale iOS profile: run make cover-ios (no $prof; iOS-only files: internal/node/nebridge/n_ios.go"
touch -t 202001020000 "$prof"
profile 0 "$prof" "" # fresh: only iOS-only packages under test

# heap.sh (make test-ios-heap) on the same stubs plus a stub fixture.
# heap <want-exit> <stderr-substring> <env>...: one heap.sh run with
# HEAP_MEMORY in $tmp; leaves its stderr in $tmp/err.
heap() {
	local want=$1 grepfor=$2 got
	shift 2
	: >"$FAKE_LOG"
	rm -f "$FAKE_LOG.pid"
	printf '# MEMORY\n' >"$tmp/memory"
	env "$@" HEAP_MEMORY="$tmp/memory" HEAP_FIXTURE="$HERE/testdata/fake-fixture" HEAP_SIMTEST=/nonexistent/nebridge.test \
		"$HERE/heap.sh" 2>"$tmp/err" >/dev/null
	got=$?
	if grep -qF "$FAKE_AUTH_KEY" "$tmp/err"; then
		bad "heap.sh ($*) printed the fixture's auth key; stderr:"
		cat "$tmp/err"
	elif [ "$got" = "$want" ] && [[ $(cat "$tmp/err") == *"$grepfor"* ]]; then
		ok "heap.sh exit $got with '$grepfor', no auth key printed ($*)"
	else
		bad "heap.sh ($*): exit $got, want $want with '$grepfor'; stderr:"
		cat "$tmp/err"
	fi
}
recorded() { grep -q "^### Run" "$tmp/memory" && grep -qx -- "- fake measurement" "$tmp/memory"; }
fixture_gone() { [ -s "$FAKE_LOG.pid" ] && ! kill -0 "$(cat "$FAKE_LOG.pid")" 2>/dev/null; }

for rc in 69 70; do
	heap 75 "pool busy, retry later (devicepool lease sim exit $rc); nothing recorded" FAKE_LEASE_RC=$rc
	if ! recorded && [ ! -e "$FAKE_LOG.pid" ] && ! grep -q "release\|spawn" "$FAKE_LOG"; then
		ok "heap pool busy ($rc): nothing recorded, no fixture, no spawn, no release"
	else
		bad "heap pool busy ($rc): calls $(tr '\n' ';' <"$FAKE_LOG")"
	fi
done
heap 1 "the fixture did not come up" FAKE_FIXTURE_RC=3
released && ! recorded && ok "heap fixture failure: lease released, nothing recorded" || bad "heap fixture failure: calls $(tr '\n' ';' <"$FAKE_LOG")"
heap 1 "FAIL: TestP4_DW_5_2_IOSHeap on simulator 0000AAAA-BBBB-CCCC-DDDD-EEEEFFFF0000 (exit 3); nothing recorded" FAKE_SPAWN_RC=3
released && fixture_gone && ! recorded && ok "heap failing test: lease released, fixture stopped, nothing recorded" ||
	bad "heap failing test: calls $(tr '\n' ';' <"$FAKE_LOG")"
heap 1 "the test wrote no results" FAKE_HEAP_NORESULT=1
! recorded && ok "heap with no results: nothing recorded" || bad "heap with no results recorded"
heap 0 "pass; appended to $tmp/memory"
if released && fixture_gone && recorded && grep -qF 'simctl spawn 0000AAAA-BBBB-CCCC-DDDD-EEEEFFFF0000 /nonexistent/nebridge.test -test.run ^TestP4_DW_5_2_IOSHeap$ ' "$FAKE_LOG"; then
	ok "heap pass: recorded, fixture stopped, lease released"
else
	bad "heap pass: memory '$(cat "$tmp/memory")', calls $(tr '\n' ';' <"$FAKE_LOG")"
fi
fixtmp=$(sed -n 's/^fixture TMPDIR //p' "$FAKE_LOG")
[[ $fixtmp == */lochness-heap.*/tmp ]] && [ ! -e "$fixtmp" ] && grep -q "fixture killed" "$tmp/err" &&
	ok "heap: the fixture's TMPDIR is under the work dir and removed; a fixture without /quit is killed" ||
	bad "heap fixture TMPDIR '$fixtmp', stderr $(tr '\n' ';' <"$tmp/err")"
heap 0 "not recorded" HEAP_ENV=LOCHNESS_IOS_HEAP_SCALE=0.1
grep -qx "scale 0.1" "$FAKE_LOG" && ! recorded && ok "heap with HEAP_ENV: passed to the simulator, not recorded" || bad "heap with HEAP_ENV: calls $(tr '\n' ';' <"$FAKE_LOG")"

# Device bring-up (plan 4 phase 7): install.sh, peer-check.sh, make
# device, check-signed.sh and the docs/ios.md guide.
# shellcheck source=scripts/ios/selftest-phase7.sh
. "$HERE/selftest-phase7.sh"
# shellcheck source=scripts/ios/selftest-phase8.sh
. "$HERE/selftest-phase8.sh"

if [ "$failed" = 0 ]; then
	echo "ios selftest: PASS"
else
	echo "ios selftest: FAIL"
fi
exit "$failed"
