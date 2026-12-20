#!/usr/bin/env bash
# lab/selftest.sh: host-side checks of lab/run.sh's argument and podman
# handling, and of lab/lib/cover.sh on stub test binaries. Needs no podman and never runs one: it points LOCHNESS_PODMAN
# at a missing path and at the fakes in lab/testdata/ (machine down; up but
# offline with no lab image). Exit 0 = pass.
set -u
LAB=$(cd "$(dirname "$0")" && pwd -P)
log=$(mktemp)
locks=$(mktemp -d)
trap 'rm -f "$log"; rm -rf "$locks"' EXIT
# Every run below takes its lab lock here, never in the real bin/.
export LAB_LOCK_DIR=$locks/lock
failed=0

expect() { # <want-exit> <stderr-substring> <env>... -- <run.sh args>...
	local want=$1 grepfor=$2 env=() got out
	shift 2
	while [ "$1" != -- ]; do env+=("$1"); shift; done
	shift
	out=$(env "${env[@]}" "$LAB/run.sh" "$@" 2>&1 >/dev/null)
	got=$?
	if [ "$got" = "$want" ] && [[ $out == *"$grepfor"* ]]; then
		echo "ok    exit $got: run.sh $* (${env[*]})"
	else
		echo "FAIL  run.sh $* (${env[*]}): exit $got, want $want with '$grepfor'; stderr:"
		echo "$out"
		failed=1
	fi
}

expect 2 "usage:" LOCHNESS_PODMAN=/nonexistent --
expect 2 "unknown scenario 'nope'" LOCHNESS_PODMAN=/nonexistent -- nope
expect 2 "usage:" LOCHNESS_PODMAN=/nonexistent -- cover extra
expect 3 "no podman: '/nonexistent' not found" LOCHNESS_PODMAN=/nonexistent -- smoke
expect 3 "no podman: '/nonexistent' not found" LOCHNESS_PODMAN=/nonexistent -- cover
expect 3 "podman machine is not running" LOCHNESS_PODMAN="$LAB/testdata/fake-podman-down" FAKE_PODMAN_LOG="$log" -- smoke
if [ "$(cat "$log")" = info ]; then
	echo "ok    only 'podman info' was called (never 'podman machine')"
else
	echo "FAIL  unexpected podman calls: $(tr '\n' ';' <"$log")"
	failed=1
fi
: >"$log"
expect 4 "building the lab image failed (offline?" LOCHNESS_PODMAN="$LAB/testdata/fake-podman-offline" FAKE_PODMAN_LOG="$log" LAB_NO_BUILD=1 -- smoke
if ! grep -q machine "$log" && grep -q '^build ' "$log"; then
	echo "ok    offline: tried one image build, never 'podman machine'"
else
	echo "FAIL  unexpected podman calls: $(tr '\n' ';' <"$log")"
	failed=1
fi
# A hash tool that fails (stubbed under both names lab_hash may pick) leaves
# no image tag: run.sh stops with exit 4 before asking podman for an image.
nohash=$(mktemp -d)
printf '#!/bin/sh\necho "hash tool broken" >&2\nexit 1\n' >"$nohash/shasum"
cp "$nohash/shasum" "$nohash/sha256sum"
chmod +x "$nohash/shasum" "$nohash/sha256sum"
: >"$log"
expect 4 "cannot hash lab/Containerfile" PATH="$nohash:$PATH" LOCHNESS_PODMAN="$LAB/testdata/fake-podman-offline" \
	FAKE_PODMAN_LOG="$log" LAB_NO_BUILD=1 -- smoke
if [ "$(tr '\n' ';' <"$log")" = "info;info --format {{.Host.Arch}};" ]; then
	echo "ok    no hash: no image lookup or build was tried"
else
	echo "FAIL  no hash: unexpected podman calls: $(tr '\n' ';' <"$log")"
	failed=1
fi
rm -rf "$nohash"
expect 5 "make build-linux build-lab ARCH=bogus failed" LOCHNESS_PODMAN="$LAB/testdata/fake-podman-offline" ARCH=bogus -- smoke
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" != 0 ]; then
	expect 6 "LAB_DIRECT=1 needs root" LAB_DIRECT=1 -- smoke
fi

# The lab lock: a live holder makes a run wait, then give up with exit 7;
# a holder that is gone is taken over; a run removes its lock when it ends.
check_lock() { # <description> <condition>...
	if "${@:2}"; then echo "ok    lock: $1"; else echo "FAIL  lock: $1"; failed=1; fi
}
check_lock "a finished run leaves no lock" [ ! -e "$LAB_LOCK_DIR" ]
mkdir "$LAB_LOCK_DIR"
echo "$$ $(LC_ALL=C TZ=UTC ps -o lstart= -p $$ | awk '{ $1 = $1; print }')" >"$LAB_LOCK_DIR/owner"
expect 7 "held by pid $$" LAB_LOCK_WAIT=0 LOCHNESS_PODMAN=/nonexistent -- smoke
check_lock "a live holder's lock is left alone" [ -f "$LAB_LOCK_DIR/owner" ]
expect 7 "gave up after 5s" LAB_LOCK_WAIT=5 LOCHNESS_PODMAN=/nonexistent -- smoke
# The same pid with another start time is a reused pid, not the holder.
echo "$$ Thu Jan 1 00:00:00 1970" >"$LAB_LOCK_DIR/owner"
expect 3 "taking over the lab lock" LOCHNESS_PODMAN=/nonexistent -- smoke
sh -c 'exit 0' &
dead=$!
wait "$dead"
mkdir -p "$LAB_LOCK_DIR"
echo "$dead $(date)" >"$LAB_LOCK_DIR/owner"
expect 3 "taking over the lab lock" LOCHNESS_PODMAN=/nonexistent -- smoke
check_lock "the run that took a stale lock over removed it" [ ! -e "$LAB_LOCK_DIR" ]
# A lock without an owner file is a run between mkdir and its owner write:
# never taken over.
mkdir "$LAB_LOCK_DIR"
expect 7 "without an owner file" LAB_LOCK_WAIT=2 LOCHNESS_PODMAN=/nonexistent -- smoke
rmdir "$LAB_LOCK_DIR"
# A run leaves alone a lock whose owner file no longer names it.
: >"$log"
expect 3 "podman machine is not running" LOCHNESS_PODMAN="$LAB/testdata/fake-podman-busy" FAKE_PODMAN_LOG="$log" \
	FAKE_BUSY_DIR="$locks/busy" FAKE_BUSY_SECONDS=0 FAKE_NEW_OWNER="$$ someone else" -- smoke
check_lock "a run does not remove a lock it no longer owns" grep -qx "$$ someone else" "$LAB_LOCK_DIR/owner"
rm -rf "$LAB_LOCK_DIR"
# The race: three runs start together on a stale lock. Only one may take it
# over, and the others must wait for it, so no two are in podman at once.
: >"$log"
for _ in 1 2 3; do
	mkdir "$LAB_LOCK_DIR"
	echo "$dead $(date)" >"$LAB_LOCK_DIR/owner"
	for _ in 1 2 3; do
		LOCHNESS_PODMAN="$LAB/testdata/fake-podman-busy" FAKE_PODMAN_LOG="$log" FAKE_BUSY_DIR="$locks/busy" \
			"$LAB/run.sh" smoke >/dev/null 2>&1 &
	done
	wait
done
check_lock "3 trials of 3 runs on a stale lock: all 9 ran, none at once" [ "$(sort "$log" | uniq -c | awk '{ print $2 $1 }')" = info9 ]
# shellcheck disable=SC2329 # called through check_lock
no_lock_left() {
	local f
	for f in "$LAB_LOCK_DIR" "$LAB_LOCK_DIR".*; do [ ! -e "$f" ] || return 1; done
}
check_lock "the race leaves no lock and no claim or removed copies" no_lock_left
# A live holder started in one time zone and language is not taken over by a
# waiter in another: both must see the same start time.
: >"$log"
TZ=UTC LANG=C LC_ALL=C LOCHNESS_PODMAN="$LAB/testdata/fake-podman-busy" FAKE_PODMAN_LOG="$log" \
	FAKE_BUSY_DIR="$locks/busy" FAKE_BUSY_SECONDS=3 "$LAB/run.sh" smoke >/dev/null 2>&1 &
holder=$!
for _ in $(seq 1 50); do [ -d "$locks/busy" ] && break; sleep 0.1; done
TZ=Asia/Kolkata LANG=fr_FR.UTF-8 LC_ALL=fr_FR.UTF-8 LOCHNESS_PODMAN="$LAB/testdata/fake-podman-busy" \
	FAKE_PODMAN_LOG="$log" FAKE_BUSY_DIR="$locks/busy" FAKE_BUSY_SECONDS=0 "$LAB/run.sh" smoke >/dev/null 2>"$locks/tz.err"
wait "$holder"
check_lock "a holder in another TZ and LANG is waited for, not taken over" \
	[ "$(sort "$log" | uniq -c | awk '{ print $2 $1 }')" = info2 ]
# shellcheck disable=SC2329 # called through check_lock
no_takeover() { ! grep -q "taking over" "$locks/tz.err"; }
check_lock "the waiter in another TZ and LANG did not report a takeover" no_takeover
# TERM to run.sh alone reaches the lab container, and the lock stays until
# the container has ended.
: >"$log"
LOCHNESS_PODMAN="$LAB/testdata/fake-podman-run" FAKE_PODMAN_LOG="$log" LAB_NO_BUILD=1 LAB_IMAGE=fake ARCH=arm64 \
	"$LAB/run.sh" smoke >/dev/null 2>&1 &
runpid=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q started "$log" && break; sleep 1; done
kill -TERM "$runpid"
wait "$runpid"
got=$?
check_lock "TERM: run.sh exits 143 (got $got)" [ "$got" = 143 ]
check_lock "TERM reaches the container, which ends while the lock is still held" [ "$(tr '\n' , <"$log")" = "started,term,lock held," ]
check_lock "TERM: the lock is gone once run.sh has exited" [ ! -e "$LAB_LOCK_DIR" ]

# lib/cover.sh on stub test binaries: one passes (and records where and how
# it ran), one fails; logs live in a mktemp dir under TMPDIR that is gone
# afterwards, and nothing is written to a fixed /tmp path.
check_cover() { # <description> <condition>...
	if "${@:2}"; then echo "ok    cover.sh: $1"; else echo "FAIL  cover.sh: $1"; failed=1; fi
}
work=$(mktemp -d)
trap 'rm -f "$log"; rm -rf "$locks" "$work"' EXIT
mkdir -p "$work/bin" "$work/src/a" "$work/src/b" "$work/tmp"
printf '#!/bin/sh\necho "pass ran in $(pwd -P) with $*" >"%s/pass.txt"\n' "$work" >"$work/bin/pass"
printf '#!/bin/sh\necho boom-from-fail\nexit 1\n' >"$work/bin/fail"
chmod +x "$work/bin/pass" "$work/bin/fail"
printf 'pass a\nfail b\n' >"$work/bin/manifest"
out=$(TMPDIR=$work/tmp bash "$LAB/lib/cover.sh" "$work/bin" "$work/src" /cov 2>&1)
got=$?
check_cover "a failing binary exits 1" [ "$got" = 1 ]
check_cover "reports ok and FAIL, each with its seconds, and the failing log" grep -qzE $'ok    a \\(pass\\) [0-9]+s\nFAIL  b \\(fail\\) [0-9]+s\nboom-from-fail' <<<"$out"
check_cover "runs from the package dir with -test.gocoverdir" grep -qF "pass ran in $(cd "$work/src/a" && pwd -P) with -test.gocoverdir=/cov -test.timeout=10m" "$work/pass.txt"
TMPDIR=$work/tmp LAB_TEST_TIMEOUT=7s bash "$LAB/lib/cover.sh" "$work/bin" "$work/src" /cov >/dev/null 2>&1
check_cover "LAB_TEST_TIMEOUT sets the per-binary timeout" grep -qF -- "-test.timeout=7s" "$work/pass.txt"
check_cover "removes its log dir" [ -z "$(ls -A "$work/tmp")" ]
check_cover "writes no /tmp/lochness-cover-<name>.log" [ ! -e /tmp/lochness-cover-pass.log ]
printf 'pass a\n' >"$work/bin/manifest"
TMPDIR=$work/tmp bash "$LAB/lib/cover.sh" "$work/bin" "$work/src" /cov >/dev/null 2>&1
check_cover "all passing exits 0" [ $? = 0 ]

# lib/topo.sh's lab_wait family on the host (this bash, under the
# scenarios' set -euo pipefail; no namespaces needed): a condition that
# comes true, one that never does (hook output to stderr, the failure
# message, nothing on stdout), wait_for_log both ways and lab_stop.
check_wait() { # <description> <condition>...
	if "${@:2}"; then echo "ok    lab_wait: $1"; else echo "FAIL  lab_wait: $1"; failed=1; fi
}
in_topo() { # <bash code>: runs it with topo.sh sourced; stdout and stderr to $work/wait.{out,err}
	LAB_STATE=$work/labstate bash -c 'set -euo pipefail; . "$1/lib/topo.sh"; mkdir -p "$LAB_LOGS"; eval "$2"' \
		in_topo "$LAB" "$1" >"$work/wait.out" 2>"$work/wait.err"
}
# shellcheck disable=SC2016 # expands in in_topo's bash
in_topo 'n=0; inc() { n=$((n + 1)); [ "$n" -ge 3 ]; }; lab_wait 2 three inc; echo "n=$n"'
check_wait "retries until the command succeeds, in this shell" [ "$(cat "$work/wait.out")" = n=3 ]
# shellcheck disable=SC2016 # expands in in_topo's bash
in_topo 'hook() { echo "hook $1"; }; LAB_ON_TIMEOUT="hook a" lab_wait 0 never false'
got=$?
check_wait "a timeout exits 1" [ "$got" = 1 ]
check_wait "a timeout prints nothing to stdout" [ ! -s "$work/wait.out" ]
check_wait "a timeout runs the hook, then fails with what it waited for" \
	[ "$(cat "$work/wait.err")" = "$(printf 'hook a\nFAIL: timed out after 0 s waiting for never')" ]
# shellcheck disable=SC2016 # expands in in_topo's bash
in_topo 'echo "serving on x" >"$LAB_LOGS/s.log"; wait_for_log s.log "^serving on" 1'
check_wait "wait_for_log finds a line" [ $? = 0 ]
# shellcheck disable=SC2016 # expands in in_topo's bash
in_topo 'echo "other line" >"$LAB_LOGS/s.log"; wait_for_log s.log nope 1'
got=$?
# One function, so check_wait sees all three conditions (a bare && list
# after check_wait would run after it printed "ok").
# shellcheck disable=SC2329 # check_wait runs it
wfl_timed_out() { [ "$got" = 1 ] && grep -q 'other line' "$work/wait.err" && grep -q 'waiting for /nope/ in s.log' "$work/wait.err"; }
check_wait "wait_for_log times out with the log printed" wfl_timed_out
# shellcheck disable=SC2016 # expands in in_topo's bash
in_topo 'n=0; try() { n=$((n + 1)); false; }; tries() { echo "tries=$n"; }; LAB_ON_TIMEOUT=tries lab_wait -3 "a past deadline" try'
got=$?
# shellcheck disable=SC2329 # check_wait runs it
past_deadline() { [ "$got" = 1 ] && [ "$(cat "$work/wait.err")" = "$(printf 'tries=1\nFAIL: timed out after 0 s waiting for a past deadline')" ]; }
check_wait "a deadline already past tries once, then fails as a 0 s wait" past_deadline
in_topo 'sleep 30 & lab_stop $! sleeper; echo stopped'
check_wait "lab_stop ends a process" [ "$(cat "$work/wait.out")" = stopped ]

# lib/topo.sh's log_errors (static-mesh's "no daemon logged an error"):
# lochnessd's stats lines are not error lines, even when a counter's name
# holds "Errors"; a real error line counts, stamped or not, and so does a
# stats-shaped line with other text after the counters.
stats='2026-11-23T12:01:00.123Z lochnessd: connmgr: stats +DERPWriteErrors=1 ReadErrors=0 +UDPSendErrors=3'
readerr='2026-11-23T12:01:00.456Z lochnessd: connmgr: UDP read error 1 on udp4 port 41641 (retrying): recvmmsg: connection refused'
panicline='panic: runtime error: index out of range [3] with length 3'
check_errors() { # <description> <want stdout> <log lines>...
	local desc=$1 want=$2
	shift 2
	mkdir -p "$work/labstate/logs"
	printf '%s\n' "$@" >"$work/labstate/logs/d.log"
	in_topo 'log_errors d.log'
	got=$?
	if [ "$got" = 0 ] && [ "$(cat "$work/wait.out")" = "$want" ]; then
		echo "ok    log_errors: $desc"
	else
		echo "FAIL  log_errors: $desc: exit $got, stdout '$(cat "$work/wait.out")', want '$want'"
		failed=1
	fi
}
check_errors "a stats line with *Errors counters is no error" "" "2026-11-23T12:00:00.000Z lochnessd: up: nodekey:ab, UDP port 41641" "$stats"
check_errors "a real error line counts" "$readerr" "$readerr"
check_errors "a stats line does not hide a real error line" "$readerr" "$stats" "$readerr" "$stats"
check_errors "an unstamped Go panic counts" "$panicline" "$panicline"
check_errors "a stats-shaped line with error text after the counters counts" "$stats error: boom" "$stats error: boom"
check_errors "a stats line from another prefix counts" "x connmgr: stats +UDPSendErrors=3" "x connmgr: stats +UDPSendErrors=3"
in_topo 'log_errors missing.log'
got=$?
if [ "$got" = 1 ] && grep -q 'FAIL: no log .*/missing.log' "$work/wait.err"; then
	echo "ok    log_errors: a missing log fails the scenario"
else
	echo "FAIL  log_errors: a missing log: exit $got, stderr '$(cat "$work/wait.err")'"
	failed=1
fi
exit "$failed"
