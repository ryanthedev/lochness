import XCTest
@testable import LochnessShared

/// Phase 6 unit tests: daily-driver status pill, overlay IP formatting,
/// actionable warning classification, peer directory search/grouping/badges,
/// live bridge metrics decoding/formatting, unconfigured detection, and
/// foreground polling gate.
final class DailyDriverTests: XCTestCase {
    // MARK: - DW-6.1: Overlay IP & Status Pill

    func testOverlayAddressStripsPrefix() {
        XCTAssertEqual(OverlayAddress.display("100.64.0.5/32"), "100.64.0.5")
        XCTAssertEqual(OverlayAddress.display("fd7a:115c:a1e0::1/128"), "fd7a:115c:a1e0::1")
        XCTAssertEqual(OverlayAddress.display(" 100.64.0.9 "), "100.64.0.9")
        XCTAssertEqual(OverlayAddress.display(""), "")
    }

    func testStatusPillStates() {
        XCTAssertEqual(
            StatusPill.resolve(phase: .on, isConnected: true, isReasserting: false, isForgotten: false, backendState: NodeStatus.running, isConfigured: true),
            StatusPill(label: "Connected", tone: .connected)
        )
        XCTAssertEqual(
            StatusPill.resolve(phase: .on, isConnected: true, isReasserting: false, isForgotten: false, backendState: "Starting", isConfigured: true),
            StatusPill(label: "Connecting", tone: .connecting)
        )
        XCTAssertEqual(
            StatusPill.resolve(phase: .on, isConnected: false, isReasserting: true, isForgotten: false, backendState: NodeStatus.running, isConfigured: true),
            StatusPill(label: "Reasserting", tone: .warning)
        )
        XCTAssertEqual(
            StatusPill.resolve(phase: .off, isConnected: false, isReasserting: false, isForgotten: false, backendState: NodeStatus.needsAuthKey, isConfigured: true),
            StatusPill(label: "Needs Auth", tone: .warning)
        )
        XCTAssertEqual(
            StatusPill.resolve(phase: .off, isConnected: false, isReasserting: false, isForgotten: true, backendState: nil, isConfigured: true),
            StatusPill(label: "Server Forgotten", tone: .disconnected)
        )
        XCTAssertEqual(
            StatusPill.resolve(phase: .stopping, isConnected: false, isReasserting: false, isForgotten: false, backendState: nil, isConfigured: true),
            StatusPill(label: "Disconnecting", tone: .connecting)
        )
        XCTAssertEqual(
            StatusPill.resolve(phase: .off, isConnected: false, isReasserting: false, isForgotten: false, backendState: nil, isConfigured: true),
            StatusPill(label: "Disconnected", tone: .disconnected)
        )
        XCTAssertEqual(
            StatusPill.resolve(phase: .off, isConnected: false, isReasserting: false, isForgotten: false, backendState: nil, isConfigured: false),
            StatusPill(label: "Not Configured", tone: .disconnected)
        )
    }

    // MARK: - DW-6.1: Actionable Warning Banners

    func testWarningClassifierExitNodeTurnOff() throws {
        let refused = try NodeStatus.decode(json(#"""
        {
          "backend_state": "Running",
          "bridge": {
            "exit_node_error": "Exit node home refused: not offering an exit node. Internet is blocked until you pick another exit node or turn it off."
          }
        }
        """#))
        let banners = WarningClassifier.banners(status: refused, selectedExitNode: "home", fallbackWarning: nil, error: nil)
        XCTAssertEqual(banners.count, 1)
        XCTAssertEqual(banners[0].action, .turnOffExitNode)
        XCTAssertEqual(banners[0].action?.buttonTitle, "Turn Off Exit Node")

        // Core exit-node warning while an exit node is selected also offers Turn Off Exit Node.
        let offline = try NodeStatus.decode(json(#"""
        {
          "backend_state": "Running",
          "warnings": ["Exit node home is offline (lochness up --exit-node \"\" stops using an exit node)"]
        }
        """#))
        let offlineBanners = WarningClassifier.banners(status: offline, selectedExitNode: "home", fallbackWarning: nil, error: nil)
        XCTAssertEqual(offlineBanners.count, 1)
        XCTAssertEqual(offlineBanners[0].action, .turnOffExitNode)
        XCTAssertFalse(offlineBanners[0].message.contains("lochness up"))
    }

    func testWarningClassifierExpiredKeyReauth() throws {
        let expired = try NodeStatus.decode(json(#"""
        {
          "backend_state": "NeedsAuthKey",
          "warning": "node key expired; run lochness up --force-reauth",
          "bridge": {
            "start_error": {"kind": "needs_auth_key", "message": "needs auth key"}
          }
        }
        """#))
        let banners = WarningClassifier.banners(status: expired, selectedExitNode: "", fallbackWarning: nil, error: nil)
        XCTAssertEqual(banners.count, 1, "expired key deduplicates redundant needs_auth_key start_error")
        XCTAssertEqual(banners[0].action, .reauthenticate)
        XCTAssertEqual(banners[0].action?.buttonTitle, "Re-authenticate")
    }

    func testWarningClassifierServerKeyChangedOpenSettings() throws {
        let changed = try NodeStatus.decode(json(#"""
        {
          "backend_state": "Starting",
          "warning": "server key changed",
          "offered_server_key": "mkey:abcd1234"
        }
        """#))
        let banners = WarningClassifier.banners(status: changed, selectedExitNode: "", fallbackWarning: nil, error: nil)
        XCTAssertEqual(banners.count, 1)
        XCTAssertEqual(banners[0].action, .openSettings)
        XCTAssertEqual(banners[0].action?.buttonTitle, "Open Settings")
        XCTAssertTrue(banners[0].message.contains("mkey:abcd1234"))

        let serverChangedErr = try NodeStatus.decode(json(#"""
        {
          "backend_state": "Stopped",
          "bridge": {
            "start_error": {"kind": "server_changed", "message": "server changed"}
          }
        }
        """#))
        let errBanners = WarningClassifier.banners(status: serverChangedErr, selectedExitNode: "", fallbackWarning: nil, error: nil)
        XCTAssertEqual(errBanners.count, 1)
        XCTAssertEqual(errBanners[0].action, .openSettings)
    }

    func testWarningClassifierFallbackAndErrors() {
        let fallbackReauth = WarningClassifier.banners(
            status: nil,
            selectedExitNode: "",
            fallbackWarning: StatusModel.expiredText,
            error: "extra app error"
        )
        XCTAssertEqual(fallbackReauth.count, 2)
        XCTAssertEqual(fallbackReauth[0].action, .reauthenticate)
        XCTAssertNil(fallbackReauth[1].action)
        XCTAssertEqual(fallbackReauth[1].message, "extra app error")

        let fallbackExit = WarningClassifier.banners(
            status: nil,
            selectedExitNode: "home",
            fallbackWarning: "Exit node home unreachable",
            error: nil
        )
        XCTAssertEqual(fallbackExit.count, 1)
        XCTAssertEqual(fallbackExit[0].action, .turnOffExitNode)

        let none = WarningClassifier.banners(status: nil, selectedExitNode: "", fallbackWarning: nil, error: nil)
        XCTAssertTrue(none.isEmpty)
    }

    // MARK: - DW-6.1: Peer Directory Grouping, Badges & Search

    private func samplePeers() throws -> [NodeStatus.Peer] {
        let status = try NodeStatus.decode(json(#"""
        {
          "backend_state": "Running",
          "peers": [
            {
              "id": 2,
              "name": "zeta-box",
              "addresses": ["100.64.0.20/32"],
              "online": true,
              "path": {"kind": "derp", "region": 1}
            },
            {
              "id": 1,
              "name": "alpha-exit",
              "addresses": ["100.64.0.10/32"],
              "online": true,
              "routes": ["0.0.0.0/0", "::/0"],
              "path": {"kind": "direct", "addr": "203.0.113.5:41641"}
            },
            {
              "id": 3,
              "name": "dormant-pi",
              "addresses": ["100.64.0.30/32"],
              "online": false
            }
          ]
        }
        """#))
        return status.peers ?? []
    }

    func testPeerDirectoryGroupingSortingAndBadges() throws {
        let sections = PeerDirectory.sections(
            peers: try samplePeers(),
            selectedExitNode: "alpha-exit",
            query: ""
        )
        XCTAssertEqual(sections.map(\.id), ["online", "offline"])
        XCTAssertEqual(sections[0].title, "Online")
        XCTAssertEqual(sections[0].peers.map(\.name), ["alpha-exit", "zeta-box"])

        let alpha = sections[0].peers[0]
        XCTAssertEqual(alpha.ip, "100.64.0.10")
        XCTAssertEqual(alpha.magicDNSName, "alpha-exit")
        XCTAssertEqual(alpha.pathBadge, .direct("203.0.113.5:41641"))
        XCTAssertEqual(alpha.pathBadge.label, "Direct")
        XCTAssertEqual(alpha.pathBadge.detail, "203.0.113.5:41641")
        XCTAssertTrue(alpha.isExitNode)
        XCTAssertTrue(alpha.offersExitNode)

        let zeta = sections[0].peers[1]
        XCTAssertEqual(zeta.ip, "100.64.0.20")
        XCTAssertEqual(zeta.pathBadge, .derp(1))
        XCTAssertEqual(zeta.pathBadge.label, "DERP")
        XCTAssertEqual(zeta.pathBadge.detail, "Region 1")
        XCTAssertFalse(zeta.isExitNode)
        XCTAssertFalse(zeta.offersExitNode)

        XCTAssertEqual(sections[1].title, "Offline")
        XCTAssertEqual(sections[1].peers.map(\.name), ["dormant-pi"])
        XCTAssertEqual(sections[1].peers[0].pathBadge, .none)
        XCTAssertEqual(sections[1].peers[0].pathBadge.label, "")
        XCTAssertNil(sections[1].peers[0].pathBadge.detail)
    }

    func testPeerDirectorySearchFiltering() throws {
        let peers = try samplePeers()

        // Match by name (case-insensitive)
        let byName = PeerDirectory.sections(peers: peers, selectedExitNode: "alpha-exit", query: "ZETA")
        XCTAssertEqual(byName.count, 1)
        XCTAssertEqual(byName[0].peers.map(\.name), ["zeta-box"])

        // Match by IP
        let byIP = PeerDirectory.sections(peers: peers, selectedExitNode: "alpha-exit", query: "100.64.0.30")
        XCTAssertEqual(byIP.count, 1)
        XCTAssertEqual(byIP[0].id, "offline")
        XCTAssertEqual(byIP[0].peers.map(\.name), ["dormant-pi"])

        // Match by path badge ("derp")
        let byPath = PeerDirectory.sections(peers: peers, selectedExitNode: "alpha-exit", query: "derp")
        XCTAssertEqual(byPath.count, 1)
        XCTAssertEqual(byPath[0].peers.map(\.name), ["zeta-box"])

        // Match by active exit badge ("exit")
        let byExit = PeerDirectory.sections(peers: peers, selectedExitNode: "alpha-exit", query: "exit")
        XCTAssertEqual(byExit.count, 1)
        XCTAssertEqual(byExit[0].peers.map(\.name), ["alpha-exit"])

        // No match
        let none = PeerDirectory.sections(peers: peers, selectedExitNode: "alpha-exit", query: "nonexistent")
        XCTAssertTrue(none.isEmpty)
    }

    func testPeerDirectoryMagicDNSNameWithSuffix() throws {
        let sections = PeerDirectory.sections(
            peers: try samplePeers(),
            selectedExitNode: "",
            query: "alpha-exit.loch.net",
            dnsSuffix: ".loch.net."
        )
        XCTAssertEqual(sections.count, 1)
        XCTAssertEqual(sections[0].peers[0].magicDNSName, "alpha-exit.loch.net")
    }

    // MARK: - DW-6.2: Unconfigured Detection, BridgeMetrics & StatusSnapshot

    func testConnectFormIsConfigured() {
        var form = ConnectForm()
        XCTAssertFalse(form.isConfigured)
        form.serverURL = "   \n  "
        XCTAssertFalse(form.isConfigured)
        form.serverURL = "https://control.example.com"
        XCTAssertTrue(form.isConfigured)
    }

    func testBridgeMetricsDecodingAndFormatting() throws {
        let raw = #"""
        {
          "v": 1,
          "backend_state": "Running",
          "self": {"id": 5, "name": "iphone", "addresses": ["100.64.0.5/32"]},
          "bridge": {
            "heap_bytes": 2621440,
            "goroutines": 48,
            "rebinds": 7,
            "wakes": 3,
            "last_wake_gap_ms": 14200,
            "link_changes": 5,
            "utun_name": "utun4",
            "default_interface": "en0",
            "control_live": true,
            "fd_scan_ok": true,
            "fd_changes": 1,
            "no_peer_dropped": 2
          }
        }
        """#
        let status = try NodeStatus.decode(json(raw))
        let m = BridgeMetrics(status: status)
        XCTAssertEqual(m.backendState, "Running")
        XCTAssertTrue(m.registered)
        XCTAssertEqual(m.heapBytes, 2_621_440)
        XCTAssertEqual(m.heapFormatted, "2.50 MB")
        XCTAssertEqual(m.goroutines, 48)
        XCTAssertEqual(m.rebinds, 7)
        XCTAssertEqual(m.wakes, 3)
        XCTAssertEqual(m.lastWakeGapText, "14200 ms")
        XCTAssertEqual(m.linkChanges, 5)
        XCTAssertEqual(m.utunName, "utun4")
        XCTAssertEqual(m.defaultInterface, "en0")
        XCTAssertTrue(m.controlLive)
        XCTAssertEqual(m.fdScanText, "ok")
        XCTAssertEqual(m.fdChanges, 1)
        XCTAssertEqual(m.noPeerDropped, 2)

        XCTAssertEqual(BridgeMetrics.formatBytes(512), "512 B")
        XCTAssertEqual(BridgeMetrics.formatBytes(1536), "1.5 KB")
    }

    func testStatusScreenRetainsStatusSnapshotOnFailedStart() throws {
        let expired = try NodeStatus.decode(json(#"""
        {
          "backend_state": "NeedsAuthKey",
          "warning": "node key expired; run lochness up --force-reauth",
          "bridge": {"goroutines": 22, "heap_bytes": 1048576}
        }
        """#))
        var screen = StatusScreen()
        XCTAssertFalse(screen.disconnected(last: ContainerFiles.LastStatus(error: "expired", status: expired)))
        XCTAssertNil(screen.last, "connected status is nil when disconnected")
        XCTAssertEqual(screen.statusSnapshot, expired, "failed-start status snapshot is retained for banners and diagnostics")

        let banners = WarningClassifier.banners(
            status: screen.statusSnapshot,
            selectedExitNode: "",
            fallbackWarning: screen.warning,
            error: nil
        )
        XCTAssertEqual(banners.first?.action, .reauthenticate)

        screen.forgot()
        XCTAssertNil(screen.statusSnapshot)
        XCTAssertTrue(screen.isForgotten)
    }

    // MARK: - DW-6.3: Foreground Polling Gate

    func testPollGateTransitionsPauseOnInactiveAndResumeOnActive() {
        var gate = PollGate()
        XCTAssertFalse(gate.shouldPoll)

        // Appearing while scene is active starts polling.
        XCTAssertEqual(gate.setVisible(true), .start)
        XCTAssertTrue(gate.shouldPoll)
        XCTAssertEqual(gate.setVisible(true), .unchanged)

        // Scene moving to .inactive / .background pauses polling.
        XCTAssertEqual(gate.setSceneActive(false), .stop)
        XCTAssertFalse(gate.shouldPoll)
        XCTAssertEqual(gate.setSceneActive(false), .unchanged)

        // Returning to .active while still visible resumes polling.
        XCTAssertEqual(gate.setSceneActive(true), .start)
        XCTAssertTrue(gate.shouldPoll)

        // Disappearing stops polling; scene flips while hidden do not start it.
        XCTAssertEqual(gate.setVisible(false), .stop)
        XCTAssertFalse(gate.shouldPoll)
        XCTAssertEqual(gate.setSceneActive(false), .unchanged)
        XCTAssertEqual(gate.setSceneActive(true), .unchanged)
        XCTAssertFalse(gate.shouldPoll)
    }
}
