# scripts/ios/selftest-phase7.sh: the device bring-up checks of
# `make ios-selftest` (plan 4 phase 7), sourced by selftest.sh after its own
# cases, with its HERE, ROOT, tmp, FAKE_LOG, DEVICEPOOL, ok and bad.
# Nothing here signs, installs or leases: devicepool and xcrun are stubs,
# and `make device` runs only in a temp copy of the tracked ios/ files.
# shellcheck shell=bash
# The variables above come from selftest.sh; ok and bad always return 0,
# so `check && ok ... || bad ...` is an if-else; the printf'd stubs keep
# their $ for the stub's own shell.
# shellcheck disable=SC2154,SC2015,SC2016

# --- install.sh (DW-7.2): devicepool's refusals, the lease released.
app=$tmp/Lochness.app
mkdir -p "$app"
: >"$app/embedded.mobileprovision"
# inst <want-exit> <stderr-substring> <env>...: one install.sh run.
inst() {
	local want=$1 grepfor=$2 got
	shift 2
	: >"$FAKE_LOG"
	env "$@" INSTALL_XCRUN="$HERE/testdata/fake-xcrun" "$HERE/install.sh" "$app" 2>"$tmp/err" >/dev/null
	got=$?
	if [ "$got" = "$want" ] && [[ $(cat "$tmp/err") == *"$grepfor"* ]]; then
		ok "install.sh exit $got with '$grepfor' ($*)"
	else
		bad "install.sh ($*): exit $got, want $want with '$grepfor'; stderr:"
		cat "$tmp/err"
	fi
}
phone_released() { grep -q "^devicepool release phone --owner " "$FAKE_LOG"; }
installed() { grep -q "^xcrun devicectl device install app --device PHONE-1111-2222 $app\$" "$FAKE_LOG"; }

inst 71 "the phone is held by another devicepool owner (exit 71" FAKE_PHONE_RC=71
inst 72 "unlock the phone (devicepool exit 72)" FAKE_PHONE_RC=72
inst 73 "no paired iPhone is connected (devicepool exit 73)" FAKE_PHONE_RC=73
inst 75 "lock state is unreadable (devicepool exit 75)" FAKE_PHONE_RC=75
inst 64 "usage error" FAKE_PHONE_RC=64
inst 9 "devicepool lease phone exit 9" FAKE_PHONE_RC=9
! phone_released && ! installed && [ "$(grep -c "lease phone" "$FAKE_LOG")" = 1 ] &&
	ok "install refused: one lease attempt, no install, nothing released" ||
	bad "install refused: calls $(tr '\n' ';' <"$FAKE_LOG")"

inst 0 "installed $app on PHONE-1111-2222" DEVICEPOOL_OWNER=me DEVICEPOOL_DEVICE=Rphone
grep -qx "devicepool lease phone --device Rphone --owner me" "$FAKE_LOG" && installed &&
	grep -qx "devicepool release phone --owner me" "$FAKE_LOG" &&
	ok "install pass: leased with the owner and device, installed, released" ||
	bad "install pass: calls $(tr '\n' ';' <"$FAKE_LOG")"
inst 0 "released the phone" DEVICEPOOL_OWNER= HC_TERMINAL_ID= USER=someone
grep -qx "devicepool lease phone --owner lochness-install-someone" "$FAKE_LOG" &&
	grep -qx "devicepool release phone --owner lochness-install-someone" "$FAKE_LOG" &&
	ok "install with no owner: one default owner for lease and release" ||
	bad "install default owner: calls $(tr '\n' ';' <"$FAKE_LOG")"
inst 1 "devicectl could not install" FAKE_DEVICECTL_RC=1
phone_released && ok "install failure: phone released" || bad "install failure: calls $(tr '\n' ';' <"$FAKE_LOG")"
inst 1 "printed no device id" FAKE_PHONE_ID=
phone_released && ! installed && ok "lease with no id: released, nothing installed" || bad "no id: calls $(tr '\n' ';' <"$FAKE_LOG")"
inst 1 "devicepool release phone failed" FAKE_RELEASE_RC=1

# No DEVICEPOOL and no devicepool on PATH: straight to DEVICE_ID, no lease.
nopool=(-u DEVICEPOOL PATH=/usr/bin:/bin)
inst 0 "installed $app on PHONE-1111-2222" "${nopool[@]}" DEVICE_ID=PHONE-1111-2222
installed && ! grep -q "^devicepool" "$FAKE_LOG" &&
	ok "install without devicepool: devicectl on DEVICE_ID, no lease or release" ||
	bad "install without devicepool: calls $(tr '\n' ';' <"$FAKE_LOG")"
inst 1 "no devicepool (not on PATH, DEVICEPOOL unset) and no DEVICE_ID: set DEVICE_ID" "${nopool[@]}" DEVICE_ID=
[ ! -s "$FAKE_LOG" ] && ok "install without devicepool or DEVICE_ID: no xcrun call" ||
	bad "install without DEVICE_ID: calls $(tr '\n' ';' <"$FAKE_LOG")"
inst 1 "devicectl could not install $app on PHONE-1111-2222" "${nopool[@]}" DEVICE_ID=PHONE-1111-2222 FAKE_DEVICECTL_RC=1
! grep -q "^devicepool" "$FAKE_LOG" && ok "install without devicepool, devicectl failing: exit 1, no lease" ||
	bad "install without devicepool, devicectl failing: calls $(tr '\n' ';' <"$FAKE_LOG")"
# DEVICEPOOL unset with devicepool on PATH: the lease path, not DEVICE_ID.
mkdir -p "$tmp/pathpool"
ln -sf "$HERE/testdata/fake-devicepool" "$tmp/pathpool/devicepool"
inst 0 "released the phone" -u DEVICEPOOL PATH="$tmp/pathpool:/usr/bin:/bin" DEVICE_ID=OTHER DEVICEPOOL_OWNER=me
grep -qx "devicepool lease phone --owner me" "$FAKE_LOG" && installed && grep -qx "devicepool release phone --owner me" "$FAKE_LOG" &&
	ok "install with devicepool on PATH: leased, installed on the leased id, released" ||
	bad "install with devicepool on PATH: calls $(tr '\n' ';' <"$FAKE_LOG")"
rm "$app/embedded.mobileprovision"
inst 1 "is not a signed device build: run make -C ios device first"
! grep -q "lease" "$FAKE_LOG" && ok "unsigned app: no lease" || bad "unsigned app: calls $(tr '\n' ';' <"$FAKE_LOG")"

# --- peer-check.sh (DW-7.2).
out=$("$HERE/peer-check.sh" --dry-run 100.64.0.9 2>&1)
[ "$out" = "$(printf 'lochness status\nping -c 5 100.64.0.9')" ] &&
	ok "peer-check --dry-run prints the status and ping commands" || bad "peer-check --dry-run: '$out'"
"$HERE/peer-check.sh" --dry-run 'x; rm' >/dev/null 2>&1
[ $? = 2 ] && ok "peer-check refuses a non-address (exit 2)" || bad "peer-check took a non-address"
"$HERE/peer-check.sh" >/dev/null 2>&1
[ $? = 2 ] && ok "peer-check with no address: usage (exit 2)" || bad "peer-check with no address"
fakecli=$tmp/fake-lochness
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$FAKE_STATUS"\nexit "${FAKE_STATUS_RC:-0}"\n' >"$fakecli"
fakeping=$tmp/fake-ping
printf '#!/usr/bin/env bash\necho "ping $*"\nexit "${FAKE_PING_RC:-0}"\n' >"$fakeping"
chmod +x "$fakecli" "$fakeping"
# pc <want-exit> <stdout-substring> <env>...: one real peer-check run on the fakes.
pc() {
	local want=$1 grepfor=$2 got out
	shift 2
	out=$(env LOCHNESS="$fakecli" PEERCHECK_PING="$fakeping" "$@" "$HERE/peer-check.sh" 100.64.0.9 2>/dev/null)
	got=$?
	if [ "$got" = "$want" ] && [[ $out =~ $grepfor ]]; then
		ok "peer-check exit $got with /$grepfor/ ($*)"
	else
		bad "peer-check ($*): exit $got, want $want with '$grepfor'; stdout: $out"
	fi
}
line=$'peer:  phone  100.64.0.9/32  nodekey:00  pong 1s  direct  192.168.1.20:41641'
pc 0 "lists 100\.64\.0\.9 +PASS.*-c 5 100\.64\.0\.9 +PASS" FAKE_STATUS="$line"
pc 1 "lists 100\.64\.0\.9 +PASS.*-c 5 100\.64\.0\.9 +FAIL" FAKE_STATUS="$line" FAKE_PING_RC=2
pc 1 "lists 100\.64\.0\.9 +FAIL" FAKE_STATUS="${line//0.9\//0.90\/}"
pc 1 "lists 100\.64\.0\.9 +FAIL" FAKE_STATUS=$'self:  mac  100.64.0.9/32  nodekey:00'
pc 1 "lists 100\.64\.0\.9 +FAIL" FAKE_STATUS="$line" FAKE_STATUS_RC=1
pc 0 "lists 100\.64\.0\.9 +PASS" FAKE_STATUS=$'peer:  phone  100.64.0.9/32,fd7a::9/128  nodekey:00'

# --- make device (DW-7.1), in a temp copy of the tracked ios/ files (a
# real Developer.xcconfig is ignored by git, so it never enters the copy).
cp_ios=$tmp/devcopy
mkdir -p "$cp_ios"
(cd "$ROOT" && git ls-files --cached --others --exclude-standard ios | rsync -a --files-from=- . "$cp_ios/") || bad "copy of ios/"
dev=$cp_ios/ios
if out=$(make -C "$dev" ROOT="$ROOT" device 2>&1); then
	bad "make device without Developer.xcconfig succeeded"
elif [[ $out == *"Developer.xcconfig is missing"*"DEVELOPMENT_TEAM APP_BUNDLE_ID APP_GROUP_ID"* ]] && [[ $out != *xcodebuild* ]]; then
	ok "make device without Developer.xcconfig fails first, naming DEVELOPMENT_TEAM APP_BUNDLE_ID APP_GROUP_ID"
else
	bad "make device without Developer.xcconfig: $out"
fi
cfg=$dev/Config/Developer.xcconfig
# devcfg <want-exit> <output-substring>: developer-config.sh on $cfg.
devcfg() {
	local out got
	out=$("$dev/scripts/developer-config.sh" "$cfg" 2>&1)
	got=$?
	[ "$got" = "$1" ] && [[ $out == *"$2"* ]] && ok "developer-config.sh exit $got with '$2'" || bad "developer-config.sh: exit $got, want $1 with '$2': $out"
}
cp "$dev/Config/Developer.xcconfig.template" "$cfg"
devcfg 1 "has no value for DEVELOPMENT_TEAM APP_BUNDLE_ID APP_GROUP_ID"
printf 'DEVELOPMENT_TEAM = ABCDE12345\nAPP_BUNDLE_ID = org.example.phone // mine\n' >"$cfg"
devcfg 1 "has no value for APP_GROUP_ID"
printf 'DEVELOPMENT_TEAM = ABCDE12345\nAPP_BUNDLE_ID = org.example.phone // mine\nAPP_GROUP_ID =\n' >"$cfg"
devcfg 1 "has no value for APP_GROUP_ID"
printf '// placeholders for the selftest\nDEVELOPMENT_TEAM = ABCDE12345\nAPP_BUNDLE_ID = org.example.phone // mine\nAPP_GROUP_ID = group.org.example.phone\n' >"$cfg"
devcfg 0 "sets DEVELOPMENT_TEAM APP_BUNDLE_ID APP_GROUP_ID"

# makeN <args>: make -n with backslash-continued recipe lines joined.
makeN() { make -n -C "$dev" ROOT="$ROOT" "$@" 2>&1 | sed -e ':a' -e '/\\$/N' -e 's/\\\n[[:space:]]*/ /' -e 'ta'; }
n=$(makeN device)
dline=$(grep -- "^xcodebuild .*-sdk iphoneos" <<<"$n")
[[ -n $dline && $dline == *"-destination 'generic/platform=iOS' -allowProvisioningUpdates"* && $dline != *CODE_SIGNING_ALLOWED* &&
	$dline != *-allowProvisioningDeviceRegistration* && $n == *check-signed.sh* ]] &&
	ok "make -n device: signed xcodebuild with -allowProvisioningUpdates, generic device destination, then check-signed" ||
	bad "make -n device: $n"
n=$(makeN device DEVICE_ID=x)
dline=$(grep -- "^xcodebuild .*-sdk iphoneos" <<<"$n")
[[ $dline == *"-destination id=x -allowProvisioningDeviceRegistration"* && $dline != *generic/platform* ]] &&
	ok "make -n device DEVICE_ID=x: -destination id=x -allowProvisioningDeviceRegistration -allowProvisioningUpdates" ||
	bad "make -n device DEVICE_ID=x: $n"
n=$(makeN install)
[[ $n == *"scripts/ios/install.sh $dev/build/DeviceData/Build/Products/Debug-iphoneos/Lochness.app"* ]] &&
	ok "make -n install: install.sh on the signed build's own path" || bad "make -n install: $n"
# make install DEVICE_ID=... without devicepool: the ID, quote and space
# included, reaches devicectl through install.sh's environment.
mapp=$tmp/make-install/Lochness.app
mkdir -p "$mapp" && : >"$mapp/embedded.mobileprovision"
: >"$FAKE_LOG"
if env -u DEVICEPOOL PATH=/usr/bin:/bin INSTALL_XCRUN="$HERE/testdata/fake-xcrun" \
	make -C "$dev" ROOT="$ROOT" DEVICE_APP="$mapp" DEVICE_ID="Sam's iPhone" install >"$tmp/err" 2>&1 &&
	grep -qxF "xcrun devicectl device install app --device Sam's iPhone $mapp" "$FAKE_LOG"; then
	ok "make install DEVICE_ID=\"Sam's iPhone\" without devicepool: devicectl on that device"
else
	bad "make install DEVICE_ID without devicepool: calls $(tr '\n' ';' <"$FAKE_LOG"); output: $(cat "$tmp/err")"
fi
n=$(makeN device CONFIGURATION=Release)
dline=$(grep -- "^xcodebuild .*-sdk iphoneos" <<<"$n")
[[ $dline == *"-configuration Release"* && $n == *"check-build.sh $dev/build/DeviceData/Build/Products/Release-iphoneos/Lochness.app"* ]] &&
	ok "make -n device CONFIGURATION=Release: Release configuration and product path" || bad "make -n device CONFIGURATION=Release: $n"
n=$(makeN install CONFIGURATION=Release)
[[ $n == *"scripts/ios/install.sh $dev/build/DeviceData/Build/Products/Release-iphoneos/Lochness.app"* ]] &&
	ok "make -n install CONFIGURATION=Release: install.sh on Release product path" || bad "make -n install CONFIGURATION=Release: $n"

# The generated build settings carry the placeholders for both targets.
if (cd "$dev" && xcodegen generate --spec project.yml --quiet) 2>"$tmp/err"; then
	settings() { (cd "$dev" && xcodebuild -project Lochness.xcodeproj -target "$1" -showBuildSettings -json 2>/dev/null) |
		python3 -c 'import json,sys; s=json.load(sys.stdin)[0]["buildSettings"]; print(" ".join(s.get(k,"-") for k in ["DEVELOPMENT_TEAM","PRODUCT_BUNDLE_IDENTIFIER","APP_GROUP_ID","CODE_SIGN_STYLE"]))'; }
	want="ABCDE12345 org.example.phone group.org.example.phone Automatic"
	got=$(settings Lochness)
	[ "$got" = "$want" ] && ok "showBuildSettings Lochness: $got" || bad "showBuildSettings Lochness: '$got', want '$want'"
	want="ABCDE12345 org.example.phone.tunnel group.org.example.phone Automatic"
	got=$(settings LochnessTunnel)
	[ "$got" = "$want" ] && ok "showBuildSettings LochnessTunnel: $got" || bad "showBuildSettings LochnessTunnel: '$got', want '$want'"
	dsym=$( (cd "$dev" && xcodebuild -project Lochness.xcodeproj -target LochnessTunnel -configuration Release -showBuildSettings -json 2>/dev/null) |
		python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["buildSettings"].get("DEBUG_INFORMATION_FORMAT","-"))')
	[ "$dsym" = "dwarf-with-dsym" ] && ok "showBuildSettings Release LochnessTunnel: DEBUG_INFORMATION_FORMAT=$dsym" ||
		bad "showBuildSettings Release LochnessTunnel: DEBUG_INFORMATION_FORMAT='$dsym', want 'dwarf-with-dsym'"
else
	bad "xcodegen in the copy: $(cat "$tmp/err")"
fi

# --- check-signed.sh on fake bundles and a fake codesign.
sapp=$tmp/signed/Lochness.app
mkdir -p "$sapp/PlugIns/LochnessTunnel.appex"
for b in "$sapp" "$sapp/PlugIns/LochnessTunnel.appex"; do
	/usr/libexec/PlistBuddy -c 'Add :LochnessAppGroupID string group.org.example.phone' "$b/Info.plist" >/dev/null
done
fakecs=$tmp/fake-codesign
printf '#!/usr/bin/env bash\necho "<key>com.apple.developer.networking.networkextension</key><array><string>packet-tunnel-provider</string></array><string>${FAKE_GROUP-group.org.example.phone}</string>"\n' >"$fakecs"
chmod +x "$fakecs"
# signed <want-exit> <output-substring> <env>...
signed() {
	local want=$1 grepfor=$2 got out
	shift 2
	out=$(env CODESIGN="$fakecs" "$@" "$dev/scripts/check-signed.sh" "$sapp" 2>&1)
	got=$?
	[ "$got" = "$want" ] && [[ $out == *"$grepfor"* ]] && ok "check-signed.sh exit $got with '$grepfor' ($*)" ||
		bad "check-signed.sh ($*): exit $got, want $want with '$grepfor': $out"
}
signed 1 "has no embedded.mobileprovision: not a signed device build"
: >"$sapp/embedded.mobileprovision"
: >"$sapp/PlugIns/LochnessTunnel.appex/embedded.mobileprovision"
signed 0 "check-signed: PASS"
signed 1 "Lochness.app is signed without group.org.example.phone in its entitlements" FAKE_GROUP=group.other

# --- docs/ios.md: the build and install guide covers signing, both
# install paths and the troubleshooting table, stays short, and has the
# section Diagnostics.fdScanHint and tunnel.go's log line send readers to.
doc=$ROOT/docs/ios.md
missing=
for want in "Developer.xcconfig.template" "DEVELOPMENT_TEAM" "APP_GROUP_ID" "make -C ios device DEVICE_ID=" \
	"make -C ios install DEVICE_ID=" 'xcrun devicectl device install app --device' "DEVICEPOOL" "devicepool ls" \
	"Include Info Messages" "scripts/ios/peer-check.sh" "lochness ping" "## Troubleshooting" "OSStatus -34018"; do
	grep -qF -- "$want" "$doc" 2>/dev/null || missing+=" '$want'"
done
lines=$(wc -l <"$doc" 2>/dev/null | tr -d ' ')
[ -z "$missing" ] && [ "${lines:-0}" -le 150 ] && ok "docs/ios.md: build and install guide, both install paths, $lines lines" ||
	bad "docs/ios.md: missing$missing; ${lines:-no} lines (at most 150)"
hint=$(sed -n 's/.*fdScanHint = ".*see docs\/ios\.md, \\"\([^\\]*\)\\".*/\1/p' "$ROOT/ios/LochnessShared/Sources/LochnessShared/NodeStatus.swift")
logref=$(sed -n 's/.*(docs\/ios\.md: \([^)]*\)).*/\1/p' "$ROOT/internal/node/nebridge/tunnel.go")
[ -n "$hint" ] && [ "$hint" = "$logref" ] && grep -qx "## $hint" "$doc" &&
	sed -n "/^## $hint\$/,/^## /p" "$doc" | grep -qF 'fd scan found no utun fd' &&
	ok "docs/ios.md has the '## $hint' section that fdScanHint and tunnel.go name" ||
	bad "docs/ios.md: no '## $hint' section (fdScanHint '$hint', tunnel.go '$logref')"
