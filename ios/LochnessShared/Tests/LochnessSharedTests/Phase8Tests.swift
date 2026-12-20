import XCTest
@testable import LochnessShared

/// DW-8.2: on-demand rule lists per mode, and the mapping back.
final class OnDemandRulesTests: XCTestCase {
    typealias R = OnDemandRules.Rule

    func testP4_DW_8_2_RulesPerMode() {
        XCTAssertNil(OnDemandRules.rules(.off))
        XCTAssertEqual(OnDemandRules.rules(.wifiAndCellular), [R(.connect, .wifi), R(.connect, .cellular)])
        XCTAssertEqual(OnDemandRules.rules(.wifiOnly), [R(.connect, .wifi), R(.disconnect, .cellular)])
    }

    func testModeOfRulesIsTheInverse() {
        for m in OnDemandMode.allCases {
            XCTAssertEqual(OnDemandRules.mode(of: OnDemandRules.rules(m)), m, "\(m)")
        }
        XCTAssertEqual(OnDemandRules.mode(of: []), .off)
        XCTAssertEqual(OnDemandRules.mode(of: [R(.connect, .cellular)]), .off, "rules this app did not write")
    }

    /// Only a Connect enables on demand; Forget server's save never does.
    func testEnabledOnlyOnConnect() {
        XCTAssertTrue(OnDemandRules.enabled(.wifiAndCellular, connecting: true))
        XCTAssertTrue(OnDemandRules.enabled(.wifiOnly, connecting: true))
        XCTAssertFalse(OnDemandRules.enabled(.off, connecting: true))
        for m in OnDemandMode.allCases {
            XCTAssertFalse(OnDemandRules.enabled(m, connecting: false), "\(m) on a save that is not a Connect")
        }
    }

    func testLabels() {
        XCTAssertEqual(OnDemandMode.allCases.map(\.label), ["Off", "Wi-Fi and cellular", "Wi-Fi only"])
    }
}

private func status(_ state: String, live: Bool, linkSeq: UInt64 = 0, linkProcessed: UInt64 = 0) -> NodeStatus {
    var s = NodeStatus(backendState: state)
    var b = NodeStatus.Bridge()
    b.controlLive = live
    b.linkSeq = linkSeq
    b.linkProcessed = linkProcessed
    s.bridge = b
    return s
}

/// DW-8.2: the reasserting state machine on a scripted sequence, including
/// Go-driven link_seq dedupe and link_processed generation gating.
final class ReassertingTests: XCTestCase {
    func testP4_DW_8_2_ScriptedSequence() {
        var r = Reasserting()
        XCTAssertNil(r.pathChanged(.satisfied, linkSeq: 0), "the baseline update")
        XCTAssertFalse(r.on)
        XCTAssertNil(r.observed(status("Running", live: true)), "nothing to clear")

        // No-op path update (same linkSeq): does not reassert.
        XCTAssertNil(r.pathChanged(.satisfied, linkSeq: 0), "no-op path update does not flash VPN icon")
        XCTAssertFalse(r.on)

        // Real link change (linkSeq advances to 1): reasserts until linkProcessed >= 1 and controlLive.
        XCTAssertEqual(r.pathChanged(.satisfied, linkSeq: 1), true, "Wi-Fi -> cellular")
        XCTAssertNil(r.pathChanged(.satisfied, linkSeq: 1), "a duplicate update while on")
        XCTAssertTrue(r.wantsPoll)
        XCTAssertNil(r.observed(status("Running", live: true, linkSeq: 1, linkProcessed: 0)), "stale control_live before Go processed seq 1")
        XCTAssertNil(r.observed(status("Running", live: false, linkSeq: 1, linkProcessed: 1)), "stream not live yet")
        XCTAssertNil(r.observed(status("Starting", live: true, linkSeq: 1, linkProcessed: 1)), "not Running")
        XCTAssertEqual(r.observed(status("Running", live: true, linkSeq: 1, linkProcessed: 1)), false, "live stream clears after processed")
        XCTAssertFalse(r.on)

        // Another no-op update after clear: stays off.
        XCTAssertNil(r.pathChanged(.satisfied, linkSeq: 1), "no-op after clear stays off")
        XCTAssertFalse(r.on)

        // Airplane mode (unsatisfied): reasserts even without linkSeq change, stops polling until satisfied.
        XCTAssertEqual(r.pathChanged(.unsatisfied, linkSeq: 2), true, "airplane mode")
        XCTAssertFalse(r.wantsPoll, "no poll while unsatisfied")
        XCTAssertNil(r.observed(status("Running", live: true, linkSeq: 2, linkProcessed: 2)), "a stale live status does not clear an unsatisfied path")
        XCTAssertNil(r.pathChanged(.requiresConnection, linkSeq: 2))
        XCTAssertTrue(r.wantsPoll)
        XCTAssertNil(r.pathChanged(.satisfied, linkSeq: 3))
        XCTAssertNil(r.observed(status("Running", live: true, linkSeq: 3, linkProcessed: 2)), "must wait for seq 3")
        XCTAssertEqual(r.observed(status("Running", live: true, linkSeq: 3, linkProcessed: 3)), false)
    }

    func testNoBridgeIsNotLive() {
        var r = Reasserting()
        _ = r.pathChanged(.satisfied, linkSeq: 0)
        _ = r.pathChanged(.satisfied, linkSeq: 1)
        XCTAssertNil(r.observed(NodeStatus(backendState: "Running")))
        XCTAssertTrue(r.on)
    }
}

final class ReassertDriverTests: XCTestCase {
    var sched = FakeScheduler()
    var statuses: [NodeStatus?] = []
    var applied: [Bool] = []
    var reads = 0
    let log = LogSink()

    func driver(interval: TimeInterval = 1, maxDuration: TimeInterval = 15) -> ReassertDriver {
        ReassertDriver(scheduler: sched, interval: interval, maxDuration: maxDuration, status: { [unowned self] in
            reads += 1
            return statuses.isEmpty ? nil : statuses.removeFirst()
        }, apply: { [unowned self] in applied.append($0) }, log: log.f)
    }

    /// The flag goes on only on a real link change (linkSeq advances); no-op
    /// callbacks do not flash reasserting; polling waits for linkProcessed >= waitSeq
    /// and a live control stream, then stops.
    func testP4_DW_8_2_DriverSetsAndClears() {
        let d = driver()
        d.pathChanged(.satisfied, linkSeq: 0) // baseline
        XCTAssertEqual(sched.pendingCount, 0)
        d.pathChanged(.satisfied, linkSeq: 0) // no-op update
        XCTAssertEqual(applied, [], "no-op path update must not set reasserting")
        XCTAssertEqual(sched.pendingCount, 0)

        d.pathChanged(.satisfied, linkSeq: 1)
        XCTAssertEqual(applied, [true])
        XCTAssertEqual(reads, 0, "no read in the update's turn")
        d.pathChanged(.satisfied, linkSeq: 1) // no-op while already on: does not reset poll
        statuses = [
            status("Running", live: true, linkSeq: 1, linkProcessed: 0),  // stale live before Go processed
            status("Running", live: false, linkSeq: 1, linkProcessed: 1), // processed, stream reopening
            nil,
            status("Running", live: true, linkSeq: 1, linkProcessed: 1),  // live!
        ]
        sched.advance(by: 1)
        XCTAssertEqual(applied, [true], "stale live ignored before linkProcessed catches up")
        sched.advance(by: 1)
        XCTAssertEqual(applied, [true])
        sched.advance(by: 1)
        XCTAssertEqual(applied, [true], "no status: still on")
        sched.advance(by: 1)
        XCTAssertEqual(applied, [true, false])
        XCTAssertFalse(d.isOn)
        XCTAssertEqual(sched.pendingCount, 0, "polling stopped")
        XCTAssertEqual(log.lines, ["reasserting true (path satisfied)", "reasserting false (control stream live)"])
    }

    /// A second real link change 0.5 s after the first drops the first's poll:
    /// the flag clears only after the second change is processed.
    func testSecondUpdateRestartsTheWait() {
        let d = driver()
        d.pathChanged(.satisfied, linkSeq: 0) // baseline
        d.pathChanged(.satisfied, linkSeq: 1)
        sched.advance(by: 0.5)
        d.pathChanged(.satisfied, linkSeq: 2)
        statuses = [status("Running", live: true, linkSeq: 2, linkProcessed: 2)]
        sched.advance(by: 0.5) // 1 s after the first update
        XCTAssertEqual(reads, 0, "the first update's poll was dropped")
        XCTAssertEqual(applied, [true])
        sched.advance(by: 0.5) // 1 s after the second
        XCTAssertEqual(reads, 1)
        XCTAssertEqual(applied, [true, false])
        XCTAssertFalse(d.isOn)
    }

    /// Time cap: if the control server is temporarily unreachable after Go has
    /// finished processing the link change, reasserting clears after maxDuration
    /// so the VPN badge doesn't stay hidden indefinitely while peers still work.
    func testTimeCapClearsWhenControlUnreachable() {
        let d = driver(interval: 1, maxDuration: 3)
        d.pathChanged(.satisfied, linkSeq: 0)
        d.pathChanged(.satisfied, linkSeq: 1)
        statuses = [
            status("Running", live: false, linkSeq: 1, linkProcessed: 1),
            status("Running", live: false, linkSeq: 1, linkProcessed: 1),
            status("Running", live: false, linkSeq: 1, linkProcessed: 1),
        ]
        sched.advance(by: 1)
        XCTAssertTrue(d.isOn)
        sched.advance(by: 1)
        XCTAssertTrue(d.isOn)
        sched.advance(by: 1)
        XCTAssertFalse(d.isOn)
        XCTAssertEqual(applied, [true, false])
        XCTAssertEqual(log.lines.last, "reasserting false (timeout; control server unreachable)")
    }

    /// Unsatisfied: on, no polling; the network's return arms the poll.
    func testUnsatisfiedPollsNothing() {
        let d = driver()
        d.pathChanged(.satisfied, linkSeq: 0)
        d.pathChanged(.unsatisfied, linkSeq: 1)
        XCTAssertEqual(applied, [true])
        XCTAssertEqual(sched.pendingCount, 0)
        d.pathChanged(.satisfied, linkSeq: 2)
        statuses = [status("Running", live: true, linkSeq: 2, linkProcessed: 2)]
        sched.advance(by: 1)
        XCTAssertEqual(applied, [true, false])
    }

    /// A poll armed while the path was satisfied finds it unsatisfied: it
    /// reads nothing useful and does not re-arm.
    func testPollAfterUnsatisfiedStops() {
        let d = driver()
        d.pathChanged(.satisfied, linkSeq: 0)
        d.pathChanged(.satisfied, linkSeq: 1)
        d.pathChanged(.unsatisfied, linkSeq: 2)
        statuses = [status("Running", live: true, linkSeq: 2, linkProcessed: 2)]
        sched.advance(by: 5)
        XCTAssertEqual(reads, 0, "the poll armed before the unsatisfied update did not run")
        XCTAssertEqual(applied, [true])
        XCTAssertEqual(sched.pendingCount, 0)
    }

    /// cancel turns the flag off, drops the armed poll and starts over
    /// (the next update is a baseline again).
    func testCancel() {
        let d = driver()
        d.pathChanged(.satisfied, linkSeq: 0)
        d.pathChanged(.satisfied, linkSeq: 1)
        d.cancel()
        XCTAssertEqual(applied, [true, false])
        sched.advance(by: 5)
        XCTAssertEqual(reads, 0, "the cancelled poll read nothing")
        d.pathChanged(.satisfied, linkSeq: 0)
        XCTAssertEqual(applied, [true, false], "a baseline after cancel")
        d.cancel()
        XCTAssertEqual(applied, [true, false], "cancel while off changes nothing")
        XCTAssertEqual(log.lines.last, "reasserting false (tunnel stopping)")
    }

    /// A driver freed while a poll is armed: the poll does nothing.
    func testFreedDriver() {
        var d: ReassertDriver? = driver()
        d?.pathChanged(.satisfied, linkSeq: 0)
        d?.pathChanged(.satisfied, linkSeq: 1)
        d = nil
        sched.advance(by: 1)
        XCTAssertEqual(reads, 0)
    }

    func testStatusDecodesPhase8Fields() throws {
        let s = try NodeStatus.decode(json(#"{"v":1,"backend_state":"Running","bridge":{"control_live":true,"last_wake_gap_ms":-3000,"link_seq":4,"link_processed":3}}"#))
        XCTAssertEqual(s.bridge?.controlLive, true)
        XCTAssertEqual(s.bridge?.lastWakeGapMS, -3000)
        XCTAssertEqual(s.bridge?.linkSeq, 4)
        XCTAssertEqual(s.bridge?.linkProcessed, 3)
        let old = try NodeStatus.decode(json(#"{"v":1,"backend_state":"Running","bridge":{}}"#))
        XCTAssertEqual(old.bridge?.controlLive, false)
        XCTAssertNil(old.bridge?.lastWakeGapMS)
        XCTAssertEqual(old.bridge?.linkSeq, 0)
        XCTAssertEqual(old.bridge?.linkProcessed, 0)
    }
}

final class FakeOnDemandPrefs: OnDemandPreferences {
    var isOnDemandEnabled: Bool
    var failures: Int
    var saved: [Bool] = []
    init(enabled: Bool, failures: Int = 0) { (isOnDemandEnabled, self.failures) = (enabled, failures) }
    func savePreferences() async throws {
        saved.append(isOnDemandEnabled)
        if failures > 0 {
            failures -= 1
            throw LochnessError.file("disk full")
        }
    }
}

/// Disconnect switches on demand off and saves it; a failed save puts
/// the value back, so the retry saves again (and the caller stops nothing).
final class OnDemandSwitchTests: XCTestCase {
    func testOffSaves() async throws {
        let p = FakeOnDemandPrefs(enabled: true)
        try await OnDemandSwitch.offBeforeDisconnect(p)
        XCTAssertFalse(p.isOnDemandEnabled)
        XCTAssertEqual(p.saved, [false])
    }

    func testAlreadyOffSavesNothing() async throws {
        let p = FakeOnDemandPrefs(enabled: false)
        try await OnDemandSwitch.offBeforeDisconnect(p)
        XCTAssertEqual(p.saved, [])
    }

    func testFailedSaveRestoresAndRetrySaves() async throws {
        let p = FakeOnDemandPrefs(enabled: true, failures: 1)
        do {
            try await OnDemandSwitch.offBeforeDisconnect(p)
            XCTFail("no error")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("the tunnel stays on"), error.localizedDescription)
            XCTAssertTrue(error.localizedDescription.contains("disk full"))
        }
        XCTAssertTrue(p.isOnDemandEnabled, "restored after the failed save")
        try await OnDemandSwitch.offBeforeDisconnect(p)
        XCTAssertEqual(p.saved, [false, false], "the retry saved again")
        XCTAssertFalse(p.isOnDemandEnabled)
    }
}
