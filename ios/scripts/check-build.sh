#!/bin/bash
# check-build.sh APP: checks an unsigned Lochness.app built by `make build`
# or `make build-sim` (DW-6.2, DW-6.3): the embedded Packet Tunnel
# extension, its Info.plist, that its binary links the Go archive and the
# system libraries, and the tracked entitlements and Info.plists.
# shellcheck disable=SC2016 # the $(APP_GROUP_ID) literals are meant unexpanded
set -euo pipefail
app=${1:?usage: check-build.sh path/to/Lochness.app}
here=$(cd "$(dirname "$0")/.." && pwd)
appex=$app/PlugIns/LochnessTunnel.appex
fail() { echo "check-build: FAIL: $*" >&2; exit 1; }
ok() { echo "check-build: ok: $*"; }

[[ -d $appex ]] || fail "$appex is missing"
ok "app embeds PlugIns/LochnessTunnel.appex"

point=$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionPointIdentifier' "$appex/Info.plist")
[[ $point == com.apple.networkextension.packet-tunnel ]] || fail "extension point is $point"
principal=$(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionPrincipalClass' "$appex/Info.plist")
[[ $principal == LochnessTunnel.PacketTunnelProvider ]] || fail "principal class is $principal"
ok "appex Info.plist: $point, $principal"

bin=$appex/LochnessTunnel
[[ -f $bin ]] || fail "$bin is missing"
# nm's output is captured once: grep -q on a pipe can end it early, and
# pipefail would then report nm's SIGPIPE as a failure.
syms=$(nm -gU "$bin")
grep -q ' _lc_start$' <<<"$syms" || fail "nm: no _lc_start in $bin"
ok "nm: lc_start defined in the appex binary"
for sym in _lc_peer_ctl _lc_utun_ctl_id; do
  grep -q " $sym\$" <<<"$syms" || fail "nm: $sym (LochnessC, the utun fd scan) not in $bin"
done
ok "nm: LochnessC's lc_peer_ctl and lc_utun_ctl_id compiled for this SDK and linked (UtunFinder)"
libs=$(otool -L "$bin")
for want in Security.framework/Security CoreFoundation.framework/CoreFoundation libresolv; do
  grep -q "$want" <<<"$libs" || fail "otool -L: $want not linked"
done
ok "otool -L: Security, CoreFoundation, libresolv"
appsyms=$(nm -gU "$app/Lochness")
if grep -q ' _lc_start$' <<<"$appsyms"; then
  fail "the app binary links the Go archive"
fi
ok "the app does not link the Go archive"

for ent in App/Lochness.entitlements Tunnel/LochnessTunnel.entitlements; do
  pb() { /usr/libexec/PlistBuddy -c "Print :$1" "$here/$ent"; }
  [[ $(pb 'com.apple.developer.networking.networkextension:0') == packet-tunnel-provider ]] || fail "$ent: no packet-tunnel-provider"
  [[ $(pb 'com.apple.security.application-groups:0') == '$(APP_GROUP_ID)' ]] || fail "$ent: no app group"
done
ok "entitlements: packet-tunnel-provider and \$(APP_GROUP_ID) in both targets"

for plist in "$app/Info.plist" "$appex/Info.plist"; do
  group=$(/usr/libexec/PlistBuddy -c 'Print :LochnessAppGroupID' "$plist")
  service=$(/usr/libexec/PlistBuddy -c 'Print :LochnessKeychainService' "$plist")
  [[ -n $group && $group != *'$('* ]] || fail "$plist: LochnessAppGroupID is '$group'"
  [[ -n $service && $service != *'$('* ]] || fail "$plist: LochnessKeychainService is '$service'"
  ok "$(basename "$(dirname "$plist")")/Info.plist: LochnessAppGroupID=$group LochnessKeychainService=$service"
done
appid=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$app/Info.plist")
exid=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$appex/Info.plist")
[[ $exid == "$appid.tunnel" ]] || fail "extension id $exid is not $appid.tunnel"
ok "extension id $exid"
echo "check-build: PASS $app"
