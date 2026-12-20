# scripts/ios/lib.sh: shared by the iOS scripts (sourced).
# shellcheck shell=bash

# IOS_MIN is the deployment target (plan 4: iOS 16.0).
IOS_MIN=16.0

# IOS_TEST_PKGS are the packages scripts/ios/simtest.sh runs on a
# simulator, and whose test files make bin/cover-ios.out stale
# (scripts/ios/ios-profile.sh). Later phases add the iOS adapters.
IOS_TEST_PKGS=(./internal/node/nebridge)

# ios_env <iphoneos|iphonesimulator> <cmd>...: runs cmd with the Go and C
# toolchain set for GOOS=ios GOARCH=arm64 on that SDK.
ios_env() {
	local sdk=$1 sdkpath cc target
	shift
	sdkpath=$(xcrun --sdk "$sdk" --show-sdk-path) || return
	cc=$(xcrun --sdk "$sdk" -find clang) || return
	target=arm64-apple-ios$IOS_MIN
	[ "$sdk" = iphonesimulator ] && target=$target-simulator
	CGO_ENABLED=1 GOOS=ios GOARCH=arm64 CC=$cc \
		CGO_CFLAGS="-isysroot $sdkpath -target $target" CGO_LDFLAGS="-isysroot $sdkpath -target $target" "$@"
}

# ios_graph_pkgs: the module's packages in the GOOS=ios graph of
# ./cmd/lochness-ios and IOS_TEST_PKGS (with what their tests import), one
# per line. Run in the module root. simtest.sh measures exactly these, and
# ios-profile.sh judges freshness by their files, so the profile never
# carries blocks of a file whose edits would not stale it.
ios_graph_pkgs() {
	CGO_ENABLED=1 GOOS=ios GOARCH=arm64 go list -deps -test \
		-f '{{if and .Module .Module.Main (not .ForTest)}}{{.ImportPath}}{{end}}' ./cmd/lochness-ios "${IOS_TEST_PKGS[@]}" |
		{ grep -v '\.test$' || true; } | LC_ALL=C sort -u
}
