# lochness on an iPhone

This guide builds the lochness iOS app, signs it with your own Apple
developer account, and installs it on your iPhone. There is no TestFlight
or App Store build. The app is one settings screen plus a Packet Tunnel
extension that runs the Go node. The Simulator cannot run packet tunnels,
so you need a real phone.

## What you need

- **A paid Apple Developer account** signed in to Xcode (Xcode > Settings >
  Accounts), and its 10-character **Team ID** (developer.apple.com >
  Membership details).
- **A bundle ID and an App Group**, e.g. `com.yourname.lochness` and
  `group.com.yourname.lochness`. Xcode's automatic signing registers them,
  and the extension's ID is `<bundle ID>.tunnel`.
- **An iPhone on iOS 16 or later**, connected by USB the first time:
  - Turn on Developer Mode: Settings > Privacy & Security > Developer Mode.
    The switch shows up only after Xcode has seen the phone once (Xcode >
    Window > Devices and Simulators).
  - Find its **UDID** with `xcrun xctrace list devices`. It is the last
    bracketed part of `Your iPhone (26.x) (00008110-001A2B3C4D5E801E)`.
  - Turn off any other VPN (iOS runs one at a time).
- **A lochness-server the phone can reach**, and one more node to ping
  (see the README quickstart).

## One-time setup

Copy the signing template and fill in your values (git ignores the copy):

```sh
cp ios/Config/Developer.xcconfig.template ios/Config/Developer.xcconfig
```

```
DEVELOPMENT_TEAM = ABCDE12345
APP_BUNDLE_ID = com.yourname.lochness
APP_GROUP_ID = group.com.yourname.lochness
```

If the file is missing, or a value is empty or still `<...>`, `make -C ios
device` stops before it builds anything and names the missing keys.

Check that the phone reaches the server: `http://<server>:8080/key` in
Safari on the phone must show the `mkey:...` that `lochness-server key`
prints. If not, check the Wi-Fi, client isolation, and the firewall.

## Build and install

The first build registers the phone with your team, so pass its UDID:

```sh
make -C ios device DEVICE_ID=00008110-001A2B3C4D5E801E
make -C ios install DEVICE_ID=00008110-001A2B3C4D5E801E
```

`make device` builds the Go framework and a signed app into
`ios/build/DeviceData`, then checks it: `check-build: PASS` and
`check-signed: PASS`.

`make install` runs `xcrun devicectl device install app --device
"$DEVICE_ID"`. `DEVICE_ID` may be the UDID, the device name, or the
identifier from `xcrun devicectl list devices`. If `DEVICE_ID` is not set,
it stops with an error and installs nothing.

**With devicepool.** If `devicepool` is on your `PATH`, or `DEVICEPOOL`
names it, `make install` leases the phone first and releases it afterwards,
so no one else on this Mac uses it at the same time. It does not retry. Set
`DEVICEPOOL_DEVICE` to pick a phone when several are paired.

| devicepool exit | What to do |
|---|---|
| 71 | another owner holds the phone; `devicepool ls` shows who |
| 72 | unlock the phone and run `make -C ios install` again |
| 73 | connect the phone by USB and tap Trust |
| 75 | unlock the phone and keep it connected |
| 64 | check `DEVICEPOOL_OWNER` and `DEVICEPOOL_DEVICE` |

The first time only, trust your profile on the phone: Settings > General >
VPN & Device Management > your developer account > Trust.

## Connect

1. Open lochness on the phone.
2. Enter the server URL, e.g. `http://192.168.1.10:8080`.
3. Leave Server key empty to trust the server on first use, or paste the
   `mkey:...` from `lochness-server key`.
4. Paste a pre-auth key (`lochness-server preauthkey create`).
5. Turn on Connect. The first time, iOS asks to add a VPN configuration:
   tap Allow and enter your passcode.

Within a few seconds the status shows `Running`, the phone's overlay
address, and its peers. From the Mac, `lochness ping <phone name>` checks
the path, and `scripts/ios/peer-check.sh <phone address>` checks both
`lochness status` and ICMP ping.

The pre-auth key is deleted from the Keychain once the phone registers;
reconnects reuse the node's own keys. **Forget server** clears the pinned
server so you can register again.

## Logs

The extension logs every step to the unified log, and the Go node logs
there too. On the Mac open Console.app, select the iPhone, click Start
streaming, and search `subsystem:com.yourname.lochness.tunnel`. The app
logs under `com.yourname.lochness`. Turn on Action > Include Info Messages.
No line ever contains a private key or the pre-auth key.

On every connect the extension logs one diagnostics line and the full
`lc_status` JSON. The app's Status section shows the same line:

```
diagnostics: state Running, registered yes, fd scan ok, utun utun4, fd changes 0, default interface en0
```

## fd scan

The Go node reads and writes packets through the tunnel's utun file
descriptor. iOS does not hand the extension that descriptor, so at each
settings apply the extension scans its open fds for the utun. When the
scan works, the log shows:

```
nebridge: tunnel 1: apply_settings 1: fd scan found utun fd N
nebridge: tunnel 1: attached the utun fd N (utunK)
```

When it fails, the app shows `The tunnel did not come up within 30 s ...`
followed by `The utun fd scan found no utun: see docs/ios.md, "fd scan".`
The log shows `fd scan found no utun fd`, and the diagnostics line says
`fd scan failed`, possibly later while Running.

This means the fd scan does not work on this iOS version, and rebuilding
will not fix it. Open an issue with the iOS version, the device model, and
the extension log from `startTunnel` to the diagnostics line (it includes
the `lc_status` JSON). The fix is a different data path (`packetFlow`).

## Troubleshooting

| Symptom | What to do |
|---|---|
| `Developer.xcconfig is missing` | see One-time setup |
| `No account for team` / `No profiles for ...` | sign in under Xcode > Settings > Accounts; the Team ID must be that account's |
| `check-signed: FAIL: ... signed without group...` | open `ios/Lochness.xcodeproj`, check the team and App Group under each target's Signing & Capabilities, build again |
| `Keychain read of lochness.authkey failed (OSStatus -34018)` | same cause: the extension's signature lacks the App Group |
| `fd scan found no utun` | see [fd scan](#fd-scan) |
| `did not come up within 30 s` with a dial error | the phone cannot reach the server; redo the Safari check |
| `Enter a pre-auth key` | a new phone, or one the server deleted, needs a pre-auth key |
| `now offers key mkey:..., but this node pinned ...` | the server key changed; if you trust it, paste it as Server key, or tap Forget server |
| peers show `derp`, not `direct`, on the same Wi-Fi | the Wi-Fi isolates clients; DERP still works |
