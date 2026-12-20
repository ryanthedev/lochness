#!/usr/bin/env bash
set -euo pipefail

: "${LOCHNESS_SERVER_URL:?LOCHNESS_SERVER_URL is required}"
: "${LOCHNESS_AUTH_KEY:?LOCHNESS_AUTH_KEY is required}"
HOSTNAME_ARG="${LOCHNESS_HOSTNAME:-fly-exit}"
MAX_TTL="${LOCHNESS_MAX_TTL_SECONDS:-28800}"

# Enable IP forwarding for exit-node routing (best-effort in microVM).
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true

# Ensure /dev/net/tun exists.
if [ ! -c /dev/net/tun ]; then
    mkdir -p /dev/net
    mknod /dev/net/tun c 10 200
    chmod 0666 /dev/net/tun
fi

mkdir -p /var/lib/lochness /var/run
/usr/local/bin/lochnessd --state /var/lib/lochness --max-flows 32768 &
DAEMON_PID=$!

cleanup() {
    kill -TERM "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
}
trap cleanup INT TERM

for _ in $(seq 1 40); do
    [ -S /var/run/lochnessd.sock ] && break
    sleep 0.25
done

UP_ARGS=(
    --server "$LOCHNESS_SERVER_URL"
    --authkey -
    --hostname "$HOSTNAME_ARG"
    --advertise-exit-node
)
if [ -n "${LOCHNESS_SERVER_KEY:-}" ]; then
    UP_ARGS+=(--server-key "$LOCHNESS_SERVER_KEY")
fi
printf '%s\n' "$LOCHNESS_AUTH_KEY" | /usr/local/bin/lochness up "${UP_ARGS[@]}"

# Machine-side failsafe watchdog: exit cleanly after MAX_TTL so Fly auto_destroy
# always tears down the Machine even if the spawner is unreachable.
(
    sleep "$MAX_TTL"
    echo "exit-image: max TTL (${MAX_TTL}s) reached; shutting down" >&2
    kill -TERM "$DAEMON_PID" 2>/dev/null || true
) &

wait "$DAEMON_PID"
