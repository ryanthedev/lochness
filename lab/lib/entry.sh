#!/usr/bin/env bash
# lab/lib/entry.sh <scenario>...: runs each lab/scenarios/<scenario>.sh in
# order (inside the lab container, or on the host in direct mode) and
# exits 1 if any failed. Needs LAB_DIR and LAB_BIN (see lab/run.sh).
set -u
failed=0
for s in "$@"; do
	echo "=== RUN   $s"
	if bash "$LAB_DIR/scenarios/$s.sh"; then
		echo "--- PASS  $s"
	else
		echo "--- FAIL  $s"
		failed=1
	fi
done
exit "$failed"
