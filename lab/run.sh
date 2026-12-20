#!/usr/bin/env bash
# lab/run.sh: the lochness Linux netns lab. See lab/README.md.
#
#   lab/run.sh <scenario>...   run lab/scenarios/<scenario>.sh in order
#   lab/run.sh all             run every scenario
#   lab/run.sh cover           Linux coverage run -> bin/cover-linux.out
#
# Runs on the macOS (or Linux) host under bash 3.2 or later. Cross-compiles
# the binaries and per-package test binaries on the host, then runs the
# scenarios in `podman run --privileged` (only the container is
# privileged). It never starts, stops or reconfigures the podman machine.
#
# Environment:
#   LOCHNESS_PODMAN  podman executable (default: podman)
#   LAB_DIRECT=1     no podman: run on this Linux host directly (as root)
#   LAB_NO_BUILD=1   skip the host build; use what is in bin/linux-$ARCH
#   LAB_KEEP=1       leave each scenario's namespaces up after it ends
#   LAB_IMAGE        use this image instead of building lab/Containerfile
#   ARCH             arm64 or amd64 (default: the podman host's, or uname -m)
#   LAB_TEST_TIMEOUT per-test-binary timeout in cover mode (default 10m)
#   LAB_LOCK_DIR     the lock one run holds (default bin/.lab-lock: one run
#                    per checkout, since each run rewrites bin/linux-$ARCH/test
#                    and bin/covdata-linux; point every checkout at one path
#                    to make it one run per machine)
#   LAB_LOCK_WAIT    seconds to wait for a held lock before exit 7 (default 300, under the 600 s Bash tool cap)
#
# Exit codes (documented in lab/README.md):
#   0 pass, 1 a scenario or test binary failed, 2 usage error,
#   3 podman unavailable (executable missing, machine not running or
#     socket unreachable), 4 lab image build failed (e.g. offline),
#   5 host build failed, 6 direct mode without root, 7 the lab lock stayed
#   held for LAB_LOCK_WAIT seconds
set -u

EXIT_FAIL=1 EXIT_USAGE=2 EXIT_NO_PODMAN=3 EXIT_IMAGE=4 EXIT_BUILD=5 EXIT_NOT_ROOT=6 EXIT_LOCKED=7

# Packages whose test binaries `lab/run.sh cover` neither builds nor runs,
# because the lab image has no Go toolchain, module cache or source tree
# for them to use. One pattern per line ("dir/..." means the dir and
# everything below it), each with its reason. Their coverage comes from the
# macOS profile that `make cover` merges: a test binary built with
# -coverpkg=./... instruments only the packages it links, so no other Linux
# test binary reports them. A Linux-only file in a skipped package would be
# absent from both profiles and fail covercheck, so skipped packages must
# stay free of Linux-only files.
LAB_COVER_SKIP='
internal/buildcheck/...  # license test runs go list -deps -json; boundary, allowlist, license and covercheck tests read the real tree and the module cache
'

ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
LAB=$ROOT/lab
PODMAN=${LOCHNESS_PODMAN:-podman}
# shellcheck source=lab/lib/hash.sh
. "$LAB/lib/hash.sh"

die() { # <code> <message>
	echo "lab/run.sh: $2" >&2
	exit "$1"
}

usage() {
	{
		echo "usage: lab/run.sh <scenario>... | all | cover   (see lab/README.md)"
		echo "scenarios: $(scenario_list | tr '\n' ' ')"
		echo "exit codes: 0 pass, 1 failed, 2 usage, 3 no podman, 4 image build, 5 host build, 6 direct mode needs root, 7 lab lock held"
	} >&2
	exit "$EXIT_USAGE"
}

scenario_list() {
	local f
	for f in "$LAB"/scenarios/*.sh; do
		[ -e "$f" ] && basename "$f" .sh
	done
}

# skip_patterns prints LAB_COVER_SKIP without comments, one pattern a line.
skip_patterns() {
	echo "$LAB_COVER_SKIP" | sed 's/#.*//' | awk 'NF { print $1 }'
}

# skipped <rel-pkg> <patterns>: is the package (path relative to its
# module) matched by one of the newline-separated patterns?
skipped() {
	local rel=$1 pat base
	for pat in $2; do
		case $pat in
		*/...)
			base=${pat%/...}
			[ "$rel" = "$base" ] && return 0
			case $rel in "$base"/*) return 0 ;; esac
			;;
		*) [ "$rel" = "$pat" ] && return 0 ;;
		esac
	done
	return 1
}

# build_testbins <module-root> <out-dir> <skip-patterns>: one test binary per
# package with tests (GOOS=linux), named after its import path with "/" as
# "-" (`go test -c -o dir/` rejects the duplicate names core.test, cli.test),
# plus <out-dir>/manifest listing "<binary> <package dir>" for lib/cover.sh.
build_testbins() {
	local mod=$1 out=$2 skip=$3 modpath moddir pkg dir rel name mode
	rm -rf "$out" && mkdir -p "$out" || return 1
	# The same -covermode as `make cover`, so the profiles merge.
	mode=$(make -s -C "$ROOT" print-covermode) || return 1
	modpath=$(cd "$mod" && go list -m) || return 1
	moddir=$(cd "$mod" && go list -m -f '{{.Dir}}') || return 1
	(cd "$mod" && GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go list \
		-f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}} {{.Dir}}{{end}}' ./...) >"$out/packages" || return 1
	: >"$out/manifest"
	while read -r pkg dir; do
		[ -n "$pkg" ] || continue
		rel=${pkg#"$modpath"}
		rel=${rel#/}
		if skipped "${rel:-.}" "$skip"; then
			echo "lab/run.sh: skip test binary of $pkg (LAB_COVER_SKIP)"
			continue
		fi
		name=$(echo "$pkg" | tr / -).test
		(cd "$mod" && GOOS=linux GOARCH=$ARCH CGO_ENABLED=0 go test -c -cover \
			-coverpkg=./... -covermode="$mode" -o "$out/$name" "$pkg") || return 1
		dir=${dir#"$moddir"}
		echo "$name ${dir#/}" >>"$out/manifest"
	done <"$out/packages"
}

# proc_start <pid>: when the process started, in one normalised line. lstart
# follows TZ and the locale, so ps runs in fixed ones: runs started in other
# time zones or languages must write and read the same string.
proc_start() { LC_ALL=C TZ=UTC ps -o lstart= -p "$1" 2>/dev/null | awk '{ $1 = $1; print }'; }

# owner_live <owner>: does "<pid> <start time>" name a running process? A
# dead pid, or one reused by a process that started at another time, does not.
owner_live() {
	local start
	start=$(proc_start "${1%% *}")
	[ -n "$start" ] && [ "$1" = "${1%% *} $start" ]
}

# drop_dir <dir>: frees the path at once with a rename, then deletes the
# renamed copy.
drop_dir() {
	rm -rf "$1.gone.$$" && mv "$1" "$1.gone.$$" && rm -rf "$1.gone.$$"
}

# lab_lock takes LAB_LOCK_DIR for this run: whoever creates the directory
# (mkdir is atomic) holds it, and its owner file names the run. It waits for
# a held lock up to LAB_LOCK_WAIT seconds, then exits 7.
#
# A lock whose owner is gone is taken over in two renames. First the waiter
# renames the owner file to a name of its own: a rename is atomic, so of
# several waiters only one gets it. Then it checks the owner it got (a newer
# lock's, if the stale one was taken over meanwhile) and either gives a live
# owner back or renames the whole directory away. A run writes its owner to
# owner.tmp and renames it into place, so an owner file is never seen empty;
# an empty claim is still given back, never taken as dead. A lock without an
# owner file is never taken over: it is a run between mkdir and that rename,
# or one killed in that instant or mid-takeover, which leaves the lock for
# the user to remove.
lab_lock() {
	local dir=$LOCK_DIR wait=${LAB_LOCK_WAIT:-300} waited=0 owner claim=$LOCK_DIR.claim.$$
	LOCK_OWNER="$$ $(proc_start $$)"
	mkdir -p "$(dirname "$dir")" || die "$EXIT_LOCKED" "cannot create the parent of $dir"
	while ! mkdir "$dir" 2>/dev/null; do
		owner=$(cat "$dir/owner" 2>/dev/null)
		if [ -n "$owner" ] && ! owner_live "$owner" && mv "$dir/owner" "$claim" 2>/dev/null; then
			owner=$(cat "$claim")
			if [ -z "$owner" ] || owner_live "$owner"; then
				mv "$claim" "$dir/owner" 2>/dev/null
			else
				echo "lab/run.sh: taking over the lab lock $dir from a run that is gone (pid ${owner%% *})" >&2
				drop_dir "$dir"
			fi
			rm -f "$claim"
			continue
		fi
		if [ -n "$owner" ]; then owner="held by pid ${owner%% *} (another lab/run.sh)"; else
			owner="without an owner file (a run is taking it, or one was killed doing so: remove $dir if no lab/run.sh is running)"; fi
		[ "$waited" -lt "$wait" ] || die "$EXIT_LOCKED" "the lab lock $dir is $owner; gave up after ${wait}s (LAB_LOCK_WAIT)"
		[ $((waited % 60)) = 0 ] && echo "lab/run.sh: waiting for the lab lock $dir, $owner" >&2
		sleep 1
		waited=$((waited + 1))
	done
	if ! { echo "$LOCK_OWNER" >"$dir/owner.tmp" && mv "$dir/owner.tmp" "$dir/owner"; }; then
		rm -rf "$dir"
		die "$EXIT_LOCKED" "cannot write the owner file of $dir"
	fi
	trap release_lock EXIT
	trap 'on_signal 15' TERM
	trap 'on_signal 2' INT
	trap 'on_signal 1' HUP
}

# release_lock (the EXIT trap) removes the lock only while its owner file
# still names this run.
release_lock() {
	[ "$(cat "$LOCK_DIR/owner" 2>/dev/null)" = "$LOCK_OWNER" ] && drop_dir "$LOCK_DIR"
}

# Bash runs a signal trap only between foreground commands, so a command
# that must stop on TERM, INT or HUP runs through run_child, in the background.
# on_signal passes the signal on to it as TERM (a non-interactive shell
# starts background commands with INT ignored), and run_child exits only
# once the command has ended, so the lock outlives every lab container.
CHILD='' SIGNALLED=''
on_signal() { # <signal number>
	SIGNALLED=$1
	[ -n "$CHILD" ] || exit $((128 + SIGNALLED))
	kill -TERM "$CHILD" 2>/dev/null
}

run_child() { # <cmd>...
	local rc
	CHILD=starting # a signal before $! is known is passed on just below
	"$@" &
	CHILD=$!
	[ -z "$SIGNALLED" ] || kill -TERM "$CHILD" 2>/dev/null
	while wait "$CHILD"; rc=$?; kill -0 "$CHILD" 2>/dev/null; do :; done
	CHILD=
	[ -z "$SIGNALLED" ] || exit $((128 + SIGNALLED))
	return "$rc"
}

# check_podman exits 3 unless the podman executable exists and its machine
# (or local service) answers; `podman info` only reads.
check_podman() {
	command -v "$PODMAN" >/dev/null 2>&1 ||
		die "$EXIT_NO_PODMAN" "no podman: '$PODMAN' not found (set LOCHNESS_PODMAN, or LAB_DIRECT=1 on a Linux host)"
	"$PODMAN" info >/dev/null 2>&1 ||
		die "$EXIT_NO_PODMAN" "no podman: '$PODMAN info' failed, so the podman machine is not running or its socket is missing. Start it yourself (podman machine start); lab/run.sh never starts or stops it"
}

detect_arch() {
	local a
	if [ "$DIRECT" = 1 ]; then a=$(uname -m); else a=$("$PODMAN" info --format '{{.Host.Arch}}'); fi
	case $a in
	arm64 | aarch64) echo arm64 ;;
	amd64 | x86_64) echo amd64 ;;
	*) die "$EXIT_USAGE" "unsupported lab arch '$a'" ;;
	esac
}

# ensure_image prints the image to run, building lab/Containerfile only
# when its content-addressed tag is missing (so later runs work offline).
ensure_image() {
	local sum tag
	if [ -n "${LAB_IMAGE:-}" ]; then
		echo "$LAB_IMAGE"
		return
	fi
	sum=$(lab_hash "$LAB/Containerfile" 2>/dev/null) && [ -n "$sum" ] ||
		die "$EXIT_IMAGE" "cannot hash lab/Containerfile for the image tag (no working sha256sum or shasum)"
	tag=localhost/lochness-lab:${sum:0:12}
	if ! "$PODMAN" image exists "$tag"; then
		echo "lab/run.sh: building $tag" >&2
		"$PODMAN" build -q -t "$tag" -f "$LAB/Containerfile" "$LAB" >/dev/null ||
			die "$EXIT_IMAGE" "building the lab image failed (offline? it needs the network once: alpine and apk packages). Retry online, or set LAB_IMAGE to an image with bash iproute2 iptables tcpdump iperf3 strace"
	fi
	echo "$tag"
}

# host_build cross-compiles everything the lab runs. The source digest is
# taken before building and stored with the test binaries, so a cover run
# stamps its profile with the sources the binaries were built from (and a
# LAB_NO_BUILD=1 run cannot pass old binaries off as current).
host_build() {
	local digest
	[ "${LAB_NO_BUILD:-0}" = 1 ] && return 0
	digest=$(src_digest) && [ -n "$digest" ] || die "$EXIT_BUILD" "cannot hash the sources"
	make -s -C "$ROOT" build-linux build-lab ARCH="$ARCH" >/dev/null ||
		die "$EXIT_BUILD" "make build-linux build-lab ARCH=$ARCH failed"
	build_testbins "$ROOT" "$BIN/test" "$(skip_patterns)" ||
		die "$EXIT_BUILD" "building the Linux test binaries failed"
	echo "$digest" >"$BIN/test/source.digest"
}

# in_lab <container-cmd>... runs a command in the lab: a fresh privileged
# container with lab/ and bin/linux-$ARCH mounted read-only (cover mode adds
# the repo and the covdata directories), or the host itself in direct mode.
# --init puts catatonit in front as PID 1, so the TERM that podman passes on
# stops the container (bash as PID 1 ignores it).
in_lab() {
	if [ "$DIRECT" = 1 ]; then
		run_child env LAB_DIR="$LAB" LAB_BIN="$BIN" LAB_TESTBIN="$BIN/test" "$@"
		return
	fi
	# shellcheck disable=SC2086 # EXTRA_MOUNTS is a word list without spaces in words
	run_child "$PODMAN" run --rm --init --privileged --network none --label lochness-lab=1 \
		-v "$LAB:/lab:ro" -v "$BIN:/opt/lochness/bin:ro" $EXTRA_MOUNTS \
		-e LAB_DIR=/lab -e LAB_BIN=/opt/lochness/bin -e LAB_TESTBIN=/opt/lochness/bin/test \
		-e LAB_KEEP="${LAB_KEEP:-0}" -e LAB_TEST_TIMEOUT="${LAB_TEST_TIMEOUT:-10m}" "$IMAGE" "$@"
}

# src_digest prints a hash of every Go source, go.mod and go.sum outside
# bin/ and .git/; `make cover` merges bin/cover-linux.out only while the
# digest written next to it still matches (lab/lib/linux-profile.sh).
src_digest() { "$LAB/lib/linux-profile.sh" --digest; }

run_cover() {
	local covdir=$ROOT/bin/covdata-linux fixdir=$ROOT/bin/covdata-linux-fixture
	local fixture=$LAB/testdata/covfixture fixbin=$BIN/test-covfixture
	local bad
	if [ "${LAB_NO_BUILD:-0}" != 1 ]; then
		build_testbins "$fixture" "$fixbin" "" || die "$EXIT_BUILD" "building the covfixture test binaries failed"
	fi
	rm -rf "$covdir" "$fixdir" "$ROOT/bin/cover-linux.out" "$ROOT/bin/cover-linux.digest" "$ROOT/bin/cover-linux-fixture.out"
	mkdir -p "$covdir" "$fixdir"
	if [ "$DIRECT" = 1 ]; then
		in_lab bash "$LAB/lib/cover.sh" "$fixbin" "$fixture" "$fixdir" || die "$EXIT_FAIL" "covfixture test binaries failed"
		in_lab bash "$LAB/lib/cover.sh" "$BIN/test" "$ROOT" "$covdir" || die "$EXIT_FAIL" "Linux test binaries failed"
	else
		EXTRA_MOUNTS="-v $ROOT:/src:ro -v $covdir:/out/covdata -v $fixdir:/out/covdata-fixture"
		# shellcheck disable=SC2016 # $1 and $2 expand in the container's bash
		in_lab bash -c 'bash /lab/lib/cover.sh "$1" /src/lab/testdata/covfixture /out/covdata-fixture &&
			bash /lab/lib/cover.sh "$2" /src /out/covdata' cover \
			"/src/${fixbin#"$ROOT"/}" "/src/${BIN#"$ROOT"/}/test" || die "$EXIT_FAIL" "Linux test binaries failed"
	fi

	(cd "$fixture" && go tool covdata textfmt -i="$fixdir" -o "$ROOT/bin/cover-linux-fixture.out") ||
		die "$EXIT_FAIL" "covdata textfmt (covfixture) failed"
	# The fixture's package a has only a Linux-only file and no tests; its
	# statements must be covered by package b's test through -coverpkg.
	bad=$(awk '/^example.com\/covfixture\/a\/a_linux.go:/ { n++; if ($NF == 0) z++ } END { print (n == 0 || z > 0) }' \
		"$ROOT/bin/cover-linux-fixture.out")
	[ "$bad" = 0 ] || die "$EXIT_FAIL" "covfixture: a/a_linux.go is not covered in bin/cover-linux-fixture.out"
	echo "lab/run.sh: covfixture ok: a/a_linux.go covered by b's test (bin/cover-linux-fixture.out)"

	(cd "$ROOT" && go tool covdata textfmt -i="$covdir" -o bin/cover-linux.out) ||
		die "$EXIT_FAIL" "covdata textfmt failed"
	if cp "$BIN/test/source.digest" "$ROOT/bin/cover-linux.digest" 2>/dev/null; then
		echo "lab/run.sh: wrote bin/cover-linux.out; make cover merges it while the sources are unchanged"
	else
		echo "lab/run.sh: wrote bin/cover-linux.out without a source digest (test binaries not built by run.sh), so make cover will not merge it"
	fi
}

[ $# -gt 0 ] || usage
MODE=scenarios
if [ "$1" = cover ]; then
	[ $# -eq 1 ] || usage
	MODE=cover
elif [ "$1" = all ]; then
	[ $# -eq 1 ] || usage
	# shellcheck disable=SC2046 # scenario names have no spaces
	set -- $(scenario_list)
fi
if [ "$MODE" = scenarios ]; then
	for s in "$@"; do
		[ -f "$LAB/scenarios/$s.sh" ] || { echo "lab/run.sh: unknown scenario '$s'" >&2; usage; }
	done
fi

LOCK_DIR=${LAB_LOCK_DIR:-$ROOT/bin/.lab-lock}
lab_lock
DIRECT=${LAB_DIRECT:-0}
if [ "$DIRECT" = 1 ]; then
	[ "$(id -u)" = 0 ] || die "$EXIT_NOT_ROOT" "LAB_DIRECT=1 needs root (it creates network namespaces and iptables rules)"
else
	check_podman
fi
ARCH=${ARCH:-$(detect_arch)}
BIN=$ROOT/bin/linux-$ARCH
EXTRA_MOUNTS=
host_build
if [ "$DIRECT" != 1 ]; then
	IMAGE=$(ensure_image) || exit $?
fi

if [ "$MODE" = cover ]; then
	run_cover
else
	labdir=/lab
	[ "$DIRECT" = 1 ] && labdir=$LAB
	in_lab bash "$labdir/lib/entry.sh" "$@" || exit "$EXIT_FAIL"
fi
