import XCTest
@testable import LochnessShared

final class StatusScreenTests: XCTestCase {
    private func running() throws -> NodeStatus {
        try NodeStatus.decode(json(#"{"backend_state":"Running","self":{"name":"phone","addresses":["100.64.0.5/32"]}}"#))
    }
    private let failedStart = ContainerFiles.LastStatus(error: "start failed: boom", status: nil)

    func testStartsDisconnected() {
        let s = StatusScreen()
        XCTAssertEqual(s.summary, "Disconnected")
        XCTAssertNil(s.warning)
        XCTAssertEqual(s.peers, [])
    }

    func testReplyOfCurrentEpochShown() throws {
        var s = StatusScreen()
        s.vpnChanged(isOn: true)
        s.reply(.status(try running()), asked: s.epoch)
        XCTAssertEqual(s.summary, "Running  phone  100.64.0.5/32")
        s.reply(.error("no reply from the extension"), asked: s.epoch)
        XCTAssertEqual(s.summary, "no reply from the extension")
        XCTAssertEqual(s.peers, [])
    }

    func testPollsDoNotMoveTheEpoch() {
        var s = StatusScreen()
        s.vpnChanged(isOn: true)
        let e = s.epoch
        s.vpnChanged(isOn: true)  // another notification, still on
        XCTAssertEqual(s.epoch, e, "a slow reply to an earlier poll still lands")
    }

    func testReplyAfterGoingOffDropped() throws {
        var s = StatusScreen()
        s.vpnChanged(isOn: true)
        let asked = s.epoch
        s.vpnChanged(isOn: false)
        XCTAssertTrue(s.disconnected(last: nil))
        s.reply(.status(try running()), asked: asked)
        XCTAssertEqual(s.summary, "Disconnected", "a late reply does not show a stopped tunnel as running")
    }

    func testDisconnectErrorAfterGoingOnDropped() {
        var s = StatusScreen()
        XCTAssertTrue(s.disconnected(last: nil))
        let asked = s.epoch
        s.vpnChanged(isOn: true)
        s.lastDisconnectError("The VPN session failed", asked: asked)
        XCTAssertNil(s.warning)
    }

    func testDisconnectedShowsHandOffElseAsksTheSystem() {
        var s = StatusScreen()
        XCTAssertFalse(s.disconnected(last: failedStart), "a hand-off: no system question")
        XCTAssertEqual(s.warning, "start failed: boom")
        XCTAssertTrue(s.disconnected(last: nil))
        s.lastDisconnectError("The VPN session failed", asked: s.epoch)
        XCTAssertEqual(s.warning, "The VPN session failed")
        s.lastDisconnectError(nil, asked: s.epoch)
        XCTAssertNil(s.warning)
    }

    func testForgetIsNotUndoneByThePoll() {
        var s = StatusScreen()
        XCTAssertTrue(s.disconnected(last: nil))
        let asked = s.epoch
        s.lastDisconnectError("old server refused", asked: asked)
        s.forgot()
        XCTAssertEqual(s.summary, "Server forgotten: connect to register again")
        XCTAssertNil(s.warning)
        // The fetch asked before Forget answers late.
        s.lastDisconnectError("old server refused", asked: asked)
        XCTAssertNil(s.warning)
        // The 2 s poll, disconnected.
        XCTAssertFalse(s.disconnected(last: nil), "no system question while forgotten")
        XCTAssertEqual(s.summary, "Server forgotten: connect to register again")
        XCTAssertNil(s.warning)
        s.lastDisconnectError("old server refused", asked: s.epoch)
        XCTAssertNil(s.warning, "not even under the current epoch")
    }

    func testForgetWhileOnIgnoresTheDyingTunnel() throws {
        var s = StatusScreen()
        s.vpnChanged(isOn: true)
        let asked = s.epoch
        s.forgot()
        s.reply(.status(try running()), asked: asked)
        s.reply(.status(try running()), asked: s.epoch)  // a poll before the status flips off
        XCTAssertEqual(s.summary, "Server forgotten: connect to register again")
        XCTAssertEqual(s.peers, [])
        s.vpnChanged(isOn: false)
        XCTAssertFalse(s.disconnected(last: nil))
        XCTAssertEqual(s.summary, "Server forgotten: connect to register again")
    }

    func testGoingOnEndsTheForgottenState() throws {
        var s = StatusScreen()
        s.forgot()
        s.vpnChanged(isOn: true)
        s.reply(.status(try running()), asked: s.epoch)
        XCTAssertEqual(s.summary, "Running  phone  100.64.0.5/32")
        s.vpnChanged(isOn: false)
        XCTAssertFalse(s.disconnected(last: failedStart))
        XCTAssertEqual(s.summary, "Disconnected")
        XCTAssertEqual(s.warning, "start failed: boom")
    }
}
