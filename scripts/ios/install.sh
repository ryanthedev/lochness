#!/usr/bin/env bash
# scripts/ios/install.sh APP (`make -C ios install`): installs a signed
# Lochness.app (from `make -C ios device`) on the iPhone with devicectl.
#
# With devicepool (DEVICEPOOL, else `devicepool` on PATH) the phone is
# taken with `devicepool lease phone` (one holder at a time on this Mac)
# and released on every path. devicepool's refusals are mapped to what to
# do, with its exit code, and never retried: 71 the phone is held, 72 the
# phone is locked, 73 no phone connected, 75 lock state unreadable, 64
# usage error (bad flags or device).
#
# Without devicepool the app goes straight to DEVICE_ID with
# `xcrun devicectl device install app --device "$DEVICE_ID"`; with no
# DEVICE_ID it fails before calling xcrun.
#
# Environment:
#   DEVICEPOOL         devicepool binary (default: `devicepool` on PATH, else none)
#   DEVICEPOOL_OWNER   the lease owner (default $HC_TERMINAL_ID, else lochness-install-$USER)
#   DEVICEPOOL_DEVICE  which paired iPhone (name, UDID or identifier) when there are several
#   DEVICE_ID          the iPhone (UDID, name or identifier) when there is no devicepool
#   INSTALL_XCRUN      xcrun binary (tests)
set -u
app=${1:?usage: install.sh path/to/Lochness.app}
DEVICEPOOL=${DEVICEPOOL:-$(command -v devicepool || true)}
XCRUN=${INSTALL_XCRUN:-xcrun}
owner=${DEVICEPOOL_OWNER:-${HC_TERMINAL_ID:-lochness-install-${USER:-user}}}
pick=()
[ -n "${DEVICEPOOL_DEVICE:-}" ] && pick=(--device "$DEVICEPOOL_DEVICE")
again="then run make -C ios install again"

if [ ! -f "$app/embedded.mobileprovision" ]; then
	echo "install: $app is not a signed device build: run make -C ios device first" >&2
	exit 1
fi

# install_on ID: devicectl install of $app on ID.
install_on() {
	if ! "$XCRUN" devicectl device install app --device "$1" "$app"; then
		echo "install: FAIL: devicectl could not install $app on $1 (is Developer Mode on and this Mac trusted?)" >&2
		exit 1
	fi
	echo "install: installed $app on $1; open lochness on the phone (first time: trust the developer profile in Settings > General > VPN & Device Management)" >&2
}

if [ -z "$DEVICEPOOL" ]; then
	if [ -z "${DEVICE_ID:-}" ]; then
		echo "install: no devicepool (not on PATH, DEVICEPOOL unset) and no DEVICE_ID: set DEVICE_ID to the iPhone's UDID or name (xcrun devicectl list devices), e.g. make -C ios install DEVICE_ID=<udid>" >&2
		exit 1
	fi
	install_on "$DEVICE_ID"
	exit 0
fi

leased=
cleanup() {
	local rc=$?
	if [ -n "$leased" ]; then
		if "$DEVICEPOOL" release phone --owner "$owner" >&2; then
			echo "install: released the phone" >&2
		else
			echo "install: FAIL: devicepool release phone failed; run devicepool release phone --owner $owner" >&2
			rc=1
		fi
	fi
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

id=$("$DEVICEPOOL" lease phone ${pick[@]+"${pick[@]}"} --owner "$owner")
rc=$?
case $rc in
0) ;;
64) echo "install: devicepool rejected the lease arguments (exit 64, usage error): check DEVICEPOOL_OWNER and DEVICEPOOL_DEVICE, $again" >&2 ;;
71) echo "install: the phone is held by another devicepool owner (exit 71; devicepool ls shows who): wait for its release, $again" >&2 ;;
72) echo "install: unlock the phone (devicepool exit 72), $again" >&2 ;;
73) echo "install: no paired iPhone is connected (devicepool exit 73): connect it by USB and trust this Mac, $again" >&2 ;;
75) echo "install: the phone's lock state is unreadable (devicepool exit 75): unlock it and keep it connected, $again" >&2 ;;
*) echo "install: FAIL: devicepool lease phone exit $rc" >&2 ;;
esac
[ "$rc" = 0 ] || exit "$rc"
leased=1
if [ -z "$id" ]; then
	echo "install: FAIL: devicepool lease phone printed no device id" >&2
	exit 1
fi

install_on "$id"
