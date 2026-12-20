#!/usr/bin/env bash
# scripts/ios/heap.sh: `make test-ios-heap` (plan 4 Phase 5, DW-5.2/5.5).
#
# Builds the Mac fixture (internal/e2e TestIOSHeapFixture) and the
# nebridge test binary for the iOS simulator (no -cover, no -race: they
# would distort the heap figures), leases a pool simulator, starts the
# fixture, runs TestP4_DW_5_2_IOSHeap on the simulator against it
# (environment through SIMCTL_CHILD_*), and on a pass appends the measured
# values to internal/node/nebridge/MEMORY.md. The fixture and the lease
# end on every path.
#
# Exit codes: 0 pass; 1 build, fixture, test or release failure; 75 the
# pool is busy (devicepool exit 69 pool full or 70 machine busy): retry
# later, nothing recorded.
#
# Environment (scripts/ios/selftest.sh points these at fakes):
#   DEVICEPOOL      devicepool binary (default: on PATH, else ~/repos/devicepool/bin/devicepool)
#   HEAP_XCRUN      the xcrun that runs `simctl spawn` (default xcrun)
#   HEAP_MEMORY     the file results are appended to (default internal/node/nebridge/MEMORY.md)
#   HEAP_FIXTURE    a prebuilt fixture binary (default: built from ./internal/e2e)
#   HEAP_SIMTEST    a prebuilt simulator test binary (default: built from ./internal/node/nebridge)
#   HEAP_ARGS       extra simulator test binary flags
#   HEAP_ENV        extra NAME=value pairs for the simulator test (e.g. LOCHNESS_IOS_HEAP_SCALE=0.1;
#                   a run with a scale is not recorded)
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
# shellcheck source=scripts/ios/lib.sh
. "$ROOT/scripts/ios/lib.sh"
DEVICEPOOL=${DEVICEPOOL:-$(command -v devicepool || echo "$HOME/repos/devicepool/bin/devicepool")}
XCRUN=${HEAP_XCRUN:-xcrun}
MEMORY=${HEAP_MEMORY:-$ROOT/internal/node/nebridge/MEMORY.md}
read -r -a extra <<<"${HEAP_ARGS:-}"
read -r -a simenv <<<"${HEAP_ENV:-}"

work=$(mktemp -d "${TMPDIR:-/tmp}/lochness-heap.XXXXXX") && work=$(cd "$work" && pwd -P) || exit 1
udid='' fixpid=''
cleanup() {
	local rc=$?
	if [ -n "$fixpid" ]; then
		stop_fixture
	fi
	if [ -n "$udid" ]; then
		if "$DEVICEPOOL" release "$udid" >&2; then
			echo "heap: released simulator $udid" >&2
		else
			echo "heap: FAIL: devicepool release $udid failed; release it by hand" >&2
			rc=1
		fi
	fi
	rm -rf "$work"
	exit "$rc"
}
# stop_fixture asks the fixture to end (POST /quit, so its tests clean up
# their temp dirs) and kills it when it has not ended within 30 s; its
# TMPDIR is under $work either way, which cleanup removes.
stop_fixture() {
	local control end
	control=$(grep -o '"control":"[^"]*"' "$work/fixture.json" 2>/dev/null | cut -d'"' -f4)
	if [ -n "$control" ] && curl -fsS -m 5 -X POST "$control/quit" >/dev/null 2>&1; then
		end=$((SECONDS + 30))
		while kill -0 "$fixpid" 2>/dev/null && [ "$SECONDS" -lt "$end" ]; do
			sleep 0.2 # waiting for the fixture to exit, with a deadline
		done
	fi
	if kill -0 "$fixpid" 2>/dev/null; then
		kill "$fixpid" 2>/dev/null
		echo "heap: fixture killed" >&2
	fi
	wait "$fixpid" 2>/dev/null
	echo "heap: fixture stopped" >&2
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Build first, so the lease is held only while the test runs.
fixture=${HEAP_FIXTURE:-}
if [ -z "$fixture" ]; then
	fixture=$work/e2e.test
	if ! (cd "$ROOT" && go test -c -o "$fixture" ./internal/e2e); then
		echo "heap: FAIL: build the fixture" >&2
		exit 1
	fi
fi
simbin=${HEAP_SIMTEST:-}
if [ -z "$simbin" ]; then
	simbin=$work/nebridge.test
	if ! (cd "$ROOT" && ios_env iphonesimulator go test -c -o "$simbin" ./internal/node/nebridge); then
		echo "heap: FAIL: build the simulator test binary" >&2
		exit 1
	fi
fi

lease=$("$DEVICEPOOL" lease sim --name lochness-heap)
rc=$?
case $rc in
0) ;;
69 | 70)
	echo "heap: pool busy, retry later (devicepool lease sim exit $rc); nothing recorded" >&2
	exit 75
	;;
*)
	echo "heap: FAIL: devicepool lease sim exit $rc" >&2
	exit 1
	;;
esac
if ! [[ $lease =~ ^[0-9A-Fa-f-]{36}$ ]]; then
	echo "heap: FAIL: devicepool lease sim printed '$lease', not a UDID" >&2
	exit 1
fi
udid=$lease
echo "heap: leased simulator $udid" >&2

info=$work/fixture.json
mkdir -p "$work/tmp" || exit 1
TMPDIR=$work/tmp LOCHNESS_IOS_FIXTURE=1 LOCHNESS_IOS_FIXTURE_FILE=$info LOCHNESS_IOS_FIXTURE_TIMEOUT=25m \
	"$fixture" -test.run '^TestIOSHeapFixture$' -test.timeout 30m >"$work/fixture.log" 2>&1 &
fixpid=$!
deadline=$((SECONDS + 120))
until [ -s "$info" ]; do
	if ! kill -0 "$fixpid" 2>/dev/null || [ "$SECONDS" -ge "$deadline" ]; then
		echo "heap: FAIL: the fixture did not come up; its log:" >&2
		# a pre-auth key is never printed, should a log line carry one
		tail -n 40 "$work/fixture.log" | sed -E 's/lnauth-[0-9a-f]+-[0-9a-f]+/lnauth-<redacted>/g' >&2
		exit 1
	fi
	sleep 0.2 # polling the fixture file, with a deadline
done
echo "heap: fixture up ($(grep -o '"url":"[^"]*"' "$info"))" >&2 # the file also holds the auth key: not printed

out=$work/result.md
env_args=(SIMCTL_CHILD_LOCHNESS_IOS_HEAP_FIXTURE="$info" SIMCTL_CHILD_LOCHNESS_IOS_HEAP_OUT="$out")
for kv in ${simenv[@]+"${simenv[@]}"}; do
	env_args+=("SIMCTL_CHILD_$kv")
done
env "${env_args[@]}" "$XCRUN" simctl spawn "$udid" "$simbin" -test.run '^TestP4_DW_5_2_IOSHeap$' -test.v -test.timeout 15m \
	${extra[@]+"${extra[@]}"}
rc=$?
if [ -s "$out" ]; then
	echo "heap: measured:" >&2
	cat "$out" >&2
fi
if [ "$rc" != 0 ]; then
	echo "heap: FAIL: TestP4_DW_5_2_IOSHeap on simulator $udid (exit $rc); nothing recorded" >&2
	exit 1
fi
if ! grep -q '^- ' "$out" 2>/dev/null; then
	echo "heap: FAIL: the test wrote no results to $out" >&2
	exit 1
fi
if [ -n "${HEAP_ENV:-}" ]; then
	echo "heap: pass with HEAP_ENV='$HEAP_ENV': not recorded" >&2
	exit 0
fi
{
	printf '\n### Run %s (commit %s)\n\n' "$(date -u +%Y-%m-%dT%H:%MZ)" "$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
	cat "$out"
} >>"$MEMORY" || exit 1
echo "heap: pass; appended to $MEMORY" >&2
