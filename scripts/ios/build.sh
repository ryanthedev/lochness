#!/usr/bin/env bash
# scripts/ios/build.sh: `make build-ios`. Builds cmd/lochness-ios as a
# c-archive for the iPhoneOS and iPhoneSimulator SDKs (arm64) and wraps
# both in bin/ios/LochnessKit.xcframework with the hand-written headers
# (lochness.h, lochness_types.h) and module.modulemap; cgo's generated
# header is deleted. Then checks the result (DW-2.1, DW-2.4c): both
# slices in Info.plist (the simulator one marked as such), arm64 in each
# .a, and exactly the three header files. Prints each .a's size for
# internal/node/nebridge/SIZE.md.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
# shellcheck source=scripts/ios/lib.sh
. "$ROOT/scripts/ios/lib.sh"
OUT=$ROOT/bin/ios
FW=$OUT/LochnessKit.xcframework
SRC=$ROOT/cmd/lochness-ios
HEADERS=(lochness.h lochness_types.h module.modulemap)

rm -rf "$FW" "$OUT/build"
args=()
for sdk in iphoneos iphonesimulator; do
	dir=$OUT/build/$sdk
	mkdir -p "$dir/Headers"
	echo "build-ios: $sdk"
	(cd "$ROOT" && ios_env "$sdk" go build -buildmode=c-archive -trimpath -ldflags=-w -o "$dir/liblochness.a" ./cmd/lochness-ios)
	rm -f "$dir/liblochness.h"
	for h in "${HEADERS[@]}"; do cp "$SRC/$h" "$dir/Headers/"; done
	args+=(-library "$dir/liblochness.a" -headers "$dir/Headers")
done
xcodebuild -create-xcframework "${args[@]}" -output "$FW" >/dev/null

fail() { echo "build-ios: FAIL: $*" >&2; exit 1; }
plist=$FW/Info.plist
ids=$(plutil -extract AvailableLibraries json -o - "$plist")
for id in ios-arm64 ios-arm64-simulator; do
	[[ $ids == *"\"LibraryIdentifier\":\"$id\""* ]] || fail "$plist lists no $id slice: $ids"
	a=$FW/$id/liblochness.a
	info=$(lipo -info "$a")
	[[ $info == *"is architecture: arm64"* ]] || fail "lipo -info $a: $info"
	echo "build-ios: $info"
	# shellcheck disable=SC2012 # the header names are fixed, plain ASCII
	got=$(cd "$FW/$id/Headers" && ls -A | LC_ALL=C sort | tr '\n' ' ')
	want=$(printf '%s\n' "${HEADERS[@]}" | LC_ALL=C sort | tr '\n' ' ')
	[ "$got" = "$want" ] || fail "$id/Headers holds '$got', want exactly '$want' (no cgo-generated header)"
done
[[ $ids == *'"SupportedPlatformVariant":"simulator"'* ]] || fail "$plist marks no simulator slice: $ids"
for id in ios-arm64 ios-arm64-simulator; do
	echo "build-ios: size $id/liblochness.a $(stat -f %z "$FW/$id/liblochness.a") bytes"
done
echo "build-ios: ok: $FW"
