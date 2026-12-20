#!/usr/bin/env bash
# scale (plan 2 DW-1.8): idle Noise map streams on Linux. Runs
# TestScaleIdleStreams from the cross-compiled internal/e2e test binary:
# the test process is the server (core, SQLite, httpapi); it re-runs
# itself as the load generator, which holds one map stream per node from
# LOCHNESS_SCALE_SRC loopback source IPs (127.0.0.2 ...). The server
# reports its RSS, heap+stack and goroutines per idle stream; the run
# fails if heap+stack per stream at 1k or more is above 64 KiB.
# SCALE_NS overrides the stream counts (default "1000 10000"); SCALE_TLS
# the modes (default "0 1": plain HTTP, then TLS, plan 3 DW-2.4).
set -euo pipefail
# shellcheck source=lab/lib/topo.sh
. "$LAB_DIR/lib/topo.sh"
lab_begin

BIN=$LAB_TESTBIN/github.com-ryanthedev-lochness-internal-e2e.test
[ -x "$BIN" ] || lab_fail "no e2e test binary at $BIN"
ulimit -n 1048576 2>/dev/null || ulimit -n 65536 2>/dev/null || true
lab_log "open files limit $(ulimit -n); $(nproc) CPUs; $(awk '/MemTotal/ {print $2 " kB"}' /proc/meminfo) memory"
ip link set lo up
cd "$LAB_STATE"
for tls in ${SCALE_TLS:-0 1}; do
for n in ${SCALE_NS:-1000 10000}; do
	rc=0
	out=$(LOCHNESS_SCALE_TLS=$tls LOCHNESS_SCALE_N=$n LOCHNESS_SCALE_SRC=4 GOCOVERDIR="$LAB_STATE" "$BIN" \
		-test.run '^TestScaleIdleStreams$' -test.v -test.timeout 20m 2>&1) || rc=$?
	if [ "$rc" != 0 ]; then
		echo "$out" >&2
		# A status over 128 is a signal (137: SIGKILL, e.g. the OOM killer),
		# which leaves no FAIL line of the test's own.
		lab_fail "TestScaleIdleStreams with $n streams (TLS $tls) failed (exit status $rc$([ "$rc" -gt 128 ] && echo ", signal $((rc - 128))"))"
	fi
	line=$(grep -o 'SCALE idle .*' <<<"$out") || lab_fail "no SCALE line for $n streams: $out"
	stats=$(grep -o 'stats src_ips=.*' <<<"$out") || lab_fail "no load-generator stats for $n streams: $out"
	case $stats in "stats src_ips=4 "*) ;; *) lab_fail "the streams did not use 4 source IPs: $stats" ;; esac
	lab_log "$line"
	lab_log "load generator: $stats"
done
done
lab_log "scale ok"
