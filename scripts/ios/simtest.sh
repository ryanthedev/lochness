#!/usr/bin/env bash
# scripts/ios/simtest.sh: `make test-ios-sim` and `make cover-ios`.
#
# Builds the test binary of each package in IOS_TEST_PKGS (scripts/ios/lib.sh)
# for the iOS simulator (GOOS=ios, -cover over the iOS graph's packages,
# ios_graph_pkgs), leases a pool
# simulator with `devicepool lease sim`, runs each binary there with
# `xcrun simctl spawn` (environment through SIMCTL_CHILD_*), merges their
# profiles into bin/cover-ios.out, and releases the lease on every path.
# The profile is written to a temp file and moved into place only when every
# test binary passed, so a failed or refused run leaves no partial profile.
#
# Exit codes: 0 pass; 1 build, test or release failure; 75 the pool is busy
# (devicepool exit 69 pool full or 70 machine busy): retry later.
#
# Environment (tests point these at fakes, scripts/ios/selftest.sh):
#   DEVICEPOOL     devicepool binary (default: on PATH, else ~/repos/devicepool/bin/devicepool)
#   SIMTEST_XCRUN  the xcrun that runs `simctl spawn` (default xcrun)
#   SIMTEST_OUT    the merged profile (default bin/cover-ios.out)
#   SIMTEST_ARGS   extra test binary flags, e.g. -test.run=Foo
#   SIMTEST_PKGS   space-separated packages in place of IOS_TEST_PKGS
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
# shellcheck source=scripts/ios/lib.sh
. "$ROOT/scripts/ios/lib.sh"
DEVICEPOOL=${DEVICEPOOL:-$(command -v devicepool || echo "$HOME/repos/devicepool/bin/devicepool")}
XCRUN=${SIMTEST_XCRUN:-xcrun}
OUT=${SIMTEST_OUT:-$ROOT/bin/cover-ios.out}
read -r -a extra <<<"${SIMTEST_ARGS:-}"
if [ -n "${SIMTEST_PKGS:-}" ]; then
	read -r -a IOS_TEST_PKGS <<<"$SIMTEST_PKGS"
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/lochness-simtest.XXXXXX") || exit 1
udid=
cleanup() {
	local rc=$?
	if [ -n "$udid" ]; then
		if "$DEVICEPOOL" release "$udid" >&2; then
			echo "simtest: released simulator $udid" >&2
		else
			echo "simtest: FAIL: devicepool release $udid failed; release it by hand" >&2
			rc=1
		fi
	fi
	rm -rf "$work"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Build first, so the lease is held only while tests run.
set -o pipefail
if ! coverpkg=$(cd "$ROOT" && ios_graph_pkgs | paste -sd , -) || [ -z "$coverpkg" ]; then
	echo "simtest: FAIL: go list of the iOS graph" >&2
	exit 1
fi
set +o pipefail
bins=()
for i in "${!IOS_TEST_PKGS[@]}"; do
	# One directory per package: two packages may share a basename.
	pkg=${IOS_TEST_PKGS[$i]} bin=$work/$i/$(basename "${IOS_TEST_PKGS[$i]}").test
	mkdir -p "$work/$i" || exit 1
	if ! (cd "$ROOT" && ios_env iphonesimulator go test -c -covermode=set -coverpkg="$coverpkg" -o "$bin" "$pkg"); then
		echo "simtest: FAIL: build the simulator test binary of $pkg" >&2
		exit 1
	fi
	bins+=("$bin")
done

lease=$("$DEVICEPOOL" lease sim --name lochness-simtest)
rc=$?
case $rc in
0) ;;
69 | 70)
	echo "simtest: pool busy, retry later (devicepool lease sim exit $rc); no profile written" >&2
	exit 75
	;;
*)
	echo "simtest: FAIL: devicepool lease sim exit $rc" >&2
	exit 1
	;;
esac
if ! [[ $lease =~ ^[0-9A-Fa-f-]{36}$ ]]; then
	echo "simtest: FAIL: devicepool lease sim printed '$lease', not a UDID" >&2
	exit 1
fi
udid=$lease
echo "simtest: leased simulator $udid" >&2

merged=$work/cover-ios.out
echo "mode: set" >"$merged"
for i in "${!bins[@]}"; do
	bin=${bins[$i]} pkg=${IOS_TEST_PKGS[$i]}
	prof=$work/$i/cover.out
	"$XCRUN" simctl spawn "$udid" "$bin" -test.coverprofile="$prof" ${extra[@]+"${extra[@]}"}
	rc=$?
	if [ "$rc" != 0 ]; then
		echo "simtest: FAIL: $pkg on simulator $udid (exit $rc)" >&2
		exit 1
	fi
	if [ "$(head -n 1 "$prof" 2>/dev/null)" != "mode: set" ]; then
		echo "simtest: FAIL: $pkg wrote no set-mode profile at $prof" >&2
		exit 1
	fi
	tail -n +2 "$prof" >>"$merged"
	echo "simtest: ok $pkg" >&2
done
mkdir -p "$(dirname "$OUT")" && mv "$merged" "$OUT" || exit 1
echo "simtest: wrote $OUT" >&2
