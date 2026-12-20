#!/usr/bin/env bash
# lab/lib/linux-profile.sh: host-side helper for `make cover`.
#
#   lab/lib/linux-profile.sh           print bin/cover-linux.out if it exists
#                                      and was made from the current sources
#   lab/lib/linux-profile.sh --digest  print the digest of the current sources
#
# `lab/run.sh cover` writes bin/cover-linux.digest next to the profile. A
# profile from older sources is not merged (its blocks would no longer match
# the files and give false results); a warning says to rerun lab/run.sh cover.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
# shellcheck source=lab/lib/hash.sh
. "$ROOT/lab/lib/hash.sh"

# digest prints the hash of the per-file hash lines of every Go source,
# go.mod and go.sum (sorted by path), and fails when it cannot make one.
digest() (
	set -o pipefail
	cd "$ROOT" || exit 1
	files=()
	while IFS= read -r -d '' f; do files+=("$f"); done < <(find . \( -path ./bin -o -path ./.git \) -prune -o \
		\( -name '*.go' -o -name go.mod -o -name go.sum \) -type f -print0 | LC_ALL=C sort -z)
	[ "${#files[@]}" -gt 0 ] || exit 1
	sum=$(lab_hash "${files[@]}" | lab_hash | cut -c1-64) || exit 1
	[ -n "$sum" ] || exit 1
	echo "$sum"
)

if [ "${1:-}" = --digest ]; then
	digest
	exit
fi
profile=bin/cover-linux.out
[ -f "$ROOT/$profile" ] || exit 0
if ! now=$(digest); then
	echo "make cover: not merging $profile: cannot hash the sources (no working sha256sum or shasum)" >&2
elif [ "$(cat "$ROOT/bin/cover-linux.digest" 2>/dev/null)" = "$now" ]; then
	echo "$profile"
else
	echo "make cover: not merging $profile: the sources changed since it was made; rerun lab/run.sh cover to measure Linux-only files" >&2
fi
