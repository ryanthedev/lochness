import XCTest
@testable import LochnessShared

/// Phase 5: zero-reconnect live config updates (AppMessage.setPrefs,
/// PrefsUpdate.json, ProviderConfig.updatingPrefs, OnDemandRules).
final class LivePrefsTests: XCTestCase {
    func test_DW_5_2_AppMessageSetPrefsRoundTripAndReply() throws {
        let msg = AppMessage.setPrefs(exitNode: "exit", acceptRoutes: true)
        XCTAssertEqual(String(decoding: msg.data, as: UTF8.self),
                       #"{"accept_routes":true,"exit_node":"exit","op":"set_prefs"}"#)
        XCTAssertEqual(try AppMessage.decode(msg.data), msg)

        // Successful live update returns {"ok":true,"v":1}.
        var seen: (String, Bool)?
        let okReply = AppMessage.reply(
            to: AppMessage.setPrefs(exitNode: " exit ", acceptRoutes: true).data,
            status: { nil },
            setPrefs: { exit, routes in
                seen = (exit, routes)
                return 0
            }
        )
        XCTAssertEqual(seen?.0, "exit", "exit node trimmed before handing to Go")
        XCTAssertEqual(seen?.1, true)
        XCTAssertNil(AppMessage.setPrefsError(okReply))

        // No tunnel running -> error reply.
        let noTunnel = AppMessage.reply(to: msg.data, status: { nil }, setPrefs: { _, _ in nil })
        XCTAssertEqual(AppMessage.setPrefsError(noTunnel), "no tunnel is running")

        // Non-zero LC_E* return code -> error reply with LCCode text.
        let badState = AppMessage.reply(to: msg.data, status: { nil }, setPrefs: { _, _ in -3 })
        XCTAssertEqual(AppMessage.setPrefsError(badState), "update prefs failed: not valid in this state (LC_ESTATE)")

        // Invalid exit node (>255 bytes or control char) refused before calling Go.
        var called = false
        let tooLong = AppMessage.reply(
            to: AppMessage.setPrefs(exitNode: String(repeating: "a", count: 256), acceptRoutes: false).data,
            status: { nil },
            setPrefs: { _, _ in called = true; return 0 }
        )
        XCTAssertFalse(called)
        XCTAssertEqual(AppMessage.setPrefsError(tooLong), "Exit node must be at most 255 bytes with no control characters")

        let ctrlChar = AppMessage.reply(
            to: AppMessage.setPrefs(exitNode: "bad\u{07}node", acceptRoutes: false).data,
            status: { nil },
            setPrefs: { _, _ in called = true; return 0 }
        )
        XCTAssertFalse(called)
        XCTAssertEqual(AppMessage.setPrefsError(ctrlChar), "Exit node must be at most 255 bytes with no control characters")

        // Malformed set_prefs messages and replies.
        XCTAssertThrowsError(try AppMessage.decode(json(#"{"op":"set_prefs","exit_node":"exit"}"#)))
        XCTAssertThrowsError(try AppMessage.decode(json(#"{"op":"set_prefs","accept_routes":true}"#)))
        XCTAssertEqual(AppMessage.setPrefsError(nil), "no reply from the extension")
        XCTAssertEqual(AppMessage.setPrefsError(json(#"{"v":1}"#)), "set_prefs: malformed reply")
    }

    func test_DW_5_2_PrefsUpdateJSONAndProviderConfigUpdating() throws {
        let js = try PrefsUpdate.json(exitNode: "exit", acceptRoutes: true)
        XCTAssertEqual(String(decoding: js, as: UTF8.self),
                       #"{"accept_routes":true,"exit_node":"exit","v":1}"#,
                       "exact strict JSON matching nebridge.PrefsUpdate")

        let orig = try ProviderConfig(serverURL: "https://ctl.example", serverKey: Golden.pinned,
                                      hostname: "phone", exitNode: "", acceptRoutes: false, tlsCA: "system")
        let updated = try orig.updatingPrefs(exitNode: " exit ", acceptRoutes: true)
        XCTAssertEqual(updated.serverURL, orig.serverURL)
        XCTAssertEqual(updated.serverKey, orig.serverKey)
        XCTAssertEqual(updated.hostname, orig.hostname)
        XCTAssertEqual(updated.tlsCA, orig.tlsCA)
        XCTAssertEqual(updated.exitNode, "exit")
        XCTAssertEqual(updated.acceptRoutes, true)

        XCTAssertThrowsError(try orig.updatingPrefs(exitNode: String(repeating: "x", count: 256), acceptRoutes: false))

        // OnDemandRules.enabled never enables on-demand while disconnected.
        for mode in OnDemandMode.allCases {
            XCTAssertFalse(OnDemandRules.enabled(mode, connecting: false), "disconnected must never enable \(mode)")
        }
        XCTAssertFalse(OnDemandRules.enabled(.off, connecting: true))
        XCTAssertTrue(OnDemandRules.enabled(.wifiAndCellular, connecting: true))
        XCTAssertTrue(OnDemandRules.enabled(.wifiOnly, connecting: true))
    }
}
