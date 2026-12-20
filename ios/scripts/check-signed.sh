#!/bin/bash
# check-signed.sh APP: after `make device`, checks that the app and its
# Packet Tunnel extension are signed with a provisioning profile and that
# the signed entitlements carry the packet tunnel and the App Group the
# Info.plists name (LochnessAppGroupID). An App Group missing from the
# extension's entitlements is what makes its Keychain read of the
# pre-auth key the app wrote fail (OSStatus -34018), so it is checked
# here, before the phone. CODESIGN overrides the codesign binary (tests).
set -euo pipefail
app=${1:?usage: check-signed.sh path/to/Lochness.app}
codesign=${CODESIGN:-codesign}
fail() { echo "check-signed: FAIL: $*" >&2; exit 1; }
for bundle in "$app" "$app/PlugIns/LochnessTunnel.appex"; do
	[[ -f $bundle/embedded.mobileprovision ]] || fail "$bundle has no embedded.mobileprovision: not a signed device build (run make -C ios device)"
	group=$(/usr/libexec/PlistBuddy -c 'Print :LochnessAppGroupID' "$bundle/Info.plist") || fail "$bundle/Info.plist has no LochnessAppGroupID"
	ents=$("$codesign" -d --entitlements - "$bundle" 2>/dev/null) || fail "codesign cannot read the entitlements of $bundle"
	for want in packet-tunnel-provider "$group"; do
		grep -qF -- "$want" <<<"$ents" || fail "$(basename "$bundle") is signed without $want in its entitlements"
	done
	echo "check-signed: ok: $(basename "$bundle"): profile, packet-tunnel-provider, App Group $group"
done
echo "check-signed: PASS $app"
