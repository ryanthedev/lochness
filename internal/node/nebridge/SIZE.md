# LochnessKit archive sizes

`make build-ios` prints the size of each slice's `liblochness.a` (c-archive of `cmd/lochness-ios`, `-trimpath -ldflags=-w`). Record a row per phase that changes what is linked; the device binary the extension ships is smaller after the final link strips unused code.

| Date | Commit | What is linked | ios-arm64 (bytes) | ios-arm64-simulator (bytes) | Toolchain |
|---|---|---|---|---|---|
| 2026-11-24 | plan 4 phase 2 | C ABI shim + `nebridge` skeleton (config, handle table; no node core, no wireguard-go) | 3,276,448 | 3,276,448 | go1.27.4, Xcode 26.2 (iOS SDK 26.2), `-target arm64-apple-ios16.0[-simulator]` |
| 2026-11-24 | plan 4 phase 4 | full node: node core, keychainid, statestore, control, connmgr (DERP, disco, STUN), wgdevice + wireguard-go, fdtun, nesettings, pathmon | 10,069,528 | 10,069,528 | go1.27.4, Xcode 26.2 (iOS SDK 26.2), `-target arm64-apple-ios16.0[-simulator]` |
| 2026-11-24 | plan 4 phase 5 | + stagebudget, iOS tuning (tune_ios.go), pool inequality and FreeOSMemory decorator | 10,128,824 | 10,128,824 | go1.27.4, Xcode 26.2 (iOS SDK 26.2), `-target arm64-apple-ios16.0[-simulator]` |
