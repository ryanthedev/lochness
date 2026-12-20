#!/usr/bin/env bash
# lab/lib/cover.sh <testbin-dir> <src-root> <covdata-dir>: runs every test
# binary listed in <testbin-dir>/manifest ("<binary> <package dir relative
# to src-root>" per line) from its package directory, so testdata
# resolves, writing coverage counters to <covdata-dir>. Exits 1 if any
# test binary fails. Runs where no Go toolchain is needed (the lab image).
# Each binary gets LAB_TEST_TIMEOUT (default 10m; the slowest package,
# internal/e2e, takes about 3 min), so a hung test fails with its
# goroutine dump. Each line ends with the seconds the binary took.
# Each binary's output goes to a log in a private mktemp directory (removed
# on exit), never to a fixed /tmp path another user could plant or read.
set -u
bindir=$1 src=$2 covdir=$3
logdir=$(mktemp -d "${TMPDIR:-/tmp}/lochness-cover.XXXXXX") || exit 1
trap 'rm -rf "$logdir"' EXIT
failed=0
timeout=${LAB_TEST_TIMEOUT:-10m}
while read -r name dir; do
	log=$logdir/$name.log
	start=$SECONDS
	if (cd "$src/$dir" && "$bindir/$name" -test.gocoverdir="$covdir" -test.timeout="$timeout") >"$log" 2>&1; then
		echo "ok    $dir ($name) $((SECONDS - start))s"
	else
		echo "FAIL  $dir ($name) $((SECONDS - start))s"
		cat "$log"
		failed=1
	fi
done <"$bindir/manifest"
exit "$failed"
