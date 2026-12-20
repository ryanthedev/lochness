// Package nebridge composes a lochness node for the iOS Packet Tunnel
// extension, the way cmd/lochnessd does for the desktop, and talks to the
// Swift side through Host. cmd/lochness-ios exposes it as a C ABI; tests
// and internal/e2e use it directly.
//
// A Bridge holds a table of tunnels keyed by int32 handles (from 1, never
// reused in a process), at most one of them live at a time: every tunnel
// uses the host's one Keychain identity, so Start refuses a second one
// until the live tunnel's Stop has returned. Start builds one node per
// tunnel:
//
//   - keychainid over Host.SecretGet/SecretPut/SecretReplace/SecretDelete
//     (items lochness.machine, lochness.node, and lochness.node.next
//     while a node key rotation is staged), also the core's KeyRotator;
//   - statestore in Config.StateDir (the App Group container);
//   - connmgr, the WireGuard Bind and the core's Paths and EndpointSource,
//     wrapped so SetOverlay also feeds pathmon's overlay filter and Rebind
//     is counted (bridge.rebinds);
//   - wgdevice whose TUN is an fdtun.Device (Options.NewTUN in tests),
//     attached to the utun fd Swift finds after applying the settings;
//   - nesettings, the core's Router, applying the settings through
//     Host.ApplySettings and answered by SettingsDone;
//   - pathmon, the core's LinkMonitor, fed by LinkChanged;
//   - the control adapter, its clients' map streams watched for
//     bridge.control_live (the provider's reasserting signal),
//     core.NewReconciler and core.NewBackend, with Backend.Up on a
//     goroutine (Start never waits for the network).
//
// Sleep and Wake tear nothing down: Wake rebinds once (through the core
// on a changed link state, else itself) and records how far the wall
// clock ran ahead of the monotonic one across the sleep
// (bridge.last_wake_gap_ms), the evidence for wireguard-apple's GOROOT
// patch (docs/ios.md).
//
// The server-key and server-URL rules are the core's own; nebridge adds
// none. forget_server clears the stored server, pin, node ID and
// addresses (the Keychain keys stay) before Up. Stop is Backend.Close,
// then the router, device, connection manager and state store close.
//
// connmgr's iOS options: BatchSize 1 and ReadersPerFamily 1 (the darwin
// and iOS UDP path reads one datagram at a time, and the utun batch is 1),
// so wireguard-go has r = 3 receive functions (UDP v4, v6, DERP) of b = 1
// buffer each and F = r*b + max(b, 1) = 4 permanent buffer holders (plan 4
// Constraints; Phase 5's pool inequality); DERPQueueLen 32 and
// DERPSlotSize 1536 (desktop defaults 128 and 2048). Every other option is
// connmgr's default. Under GOOS=ios, New also sets wireguard-go's queue
// sizes and pool cap, the staged-packet budget and the Go memory limit
// (tune_ios.go); the device is refused when its pools cannot hold the
// budget, and Status warns when a netmap is larger than they allow.
// MEMORY.md has the values and the measurements behind them.
//
// Layer: node composition library (internal/node/nebridge/**). Imports:
// internal/node/**, kernel/**, platform/**, stdlib and the allowlist.
// Importable only by cmd/lochness-ios and internal/e2e.
package nebridge
