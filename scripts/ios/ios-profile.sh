#!/usr/bin/env bash
# scripts/ios/ios-profile.sh: host-side helper for `make cover`.
#
# Prints bin/cover-ios.out (from `make cover-ios`) when it is fresh: newer
# than go.mod, go.sum and every module file built for GOOS=ios in the iOS
# graph (the deps of ./cmd/lochness-ios and IOS_TEST_PKGS, cgo on, plus the
# test files of IOS_TEST_PKGS). A server-only edit does not stale it.
#
# A missing or stale profile is an error (exit 1, "stale iOS profile: run
# make cover-ios") once iOS-only files exist (built for GOOS=ios but not
# for GOOS=darwin), since only the simulator can cover them. Until then it
# is not needed: nothing is printed (a stale one is not merged, with a
# note). Exit 2 when go list fails.
#
# Environment: IOS_PROFILE_ROOT (module root; default this repo),
# IOS_PROFILE (default <root>/bin/cover-ios.out).
set -u
HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=scripts/ios/lib.sh
. "$HERE/lib.sh"
ROOT=$(cd "${IOS_PROFILE_ROOT:-$HERE/../..}" && pwd -P) || exit 2 # physical, as go list prints Dir
profile=${IOS_PROFILE:-$ROOT/bin/cover-ios.out}

# files <goos> <fields> <go list flags and packages>: the module's files
# (absolute) that go list names in the space-separated fields, sorted.
files() {
	# shellcheck disable=SC2016 # a go list template, not shell
	local goos=$1 tmpl='{{$d := .Dir}}' f
	for f in $2; do tmpl+="{{range .$f}}{{\$d}}/{{.}}{{\"\\n\"}}{{end}}"; done
	shift 2
	(cd "$ROOT" && CGO_ENABLED=1 GOOS=$goos GOARCH=arm64 go list -f "$tmpl" "$@") |
		{ grep "^$ROOT/" | grep -v // || true; } | LC_ALL=C sort -u # // : a test main's generated file in the build cache
}

src="GoFiles CgoFiles"
set -o pipefail
# The non-test files of the graph (including what the tests import), and
# the test files of the simulator-tested packages only. The darwin listing
# takes -e: a package with only iOS files is build-excluded there (its
# files are what this finds); the strict ios listings still catch errors.
if ! ios=$(files ios "$src" -deps -test ./cmd/lochness-ios "${IOS_TEST_PKGS[@]}") ||
	! darwin=$(files darwin "$src" -e -deps -test ./cmd/lochness-ios "${IOS_TEST_PKGS[@]}") ||
	! tests=$(files ios "TestGoFiles XTestGoFiles" "${IOS_TEST_PKGS[@]}"); then
	echo "ios-profile: go list of the iOS graph failed" >&2
	exit 2
fi
only=$(LC_ALL=C comm -23 <(echo "$ios") <(echo "$darwin") | { grep . || true; })

stale() { # <reason>
	if [ -n "$only" ]; then
		echo "stale iOS profile: run make cover-ios ($1; iOS-only files: $(echo "$only" | sed "s|^$ROOT/||" | tr '\n' ' '))" >&2
		exit 1
	fi
	[ "$1" = "no $profile" ] || echo "make cover: not merging $profile: $1" >&2
	exit 0
}

[ -f "$profile" ] || stale "no $profile"
newer=$(printf '%s\n' "$ROOT/go.mod" "$ROOT/go.sum" "$ios" "$tests" | while IFS= read -r f; do
	if [ -n "$f" ] && [ "$f" -nt "$profile" ]; then echo "$f"; fi
done | head -n 1)
[ -z "$newer" ] || stale "${newer#"$ROOT/"} is newer than it"
echo "$profile"
