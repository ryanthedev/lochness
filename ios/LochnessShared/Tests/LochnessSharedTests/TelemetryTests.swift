import XCTest
@testable import LochnessShared

final class TelemetryTests: XCTestCase {
    func testDW_3_3_MachFootprintReturnsPositiveBytes() {
        let fp = MachFootprint.bytes()
        XCTAssertNotNil(fp)
        XCTAssertGreaterThan(fp ?? 0, 0)
    }

    func testDW_3_3_StopReasonNames() {
        XCTAssertEqual(StopReasonName.name(for: 0), "none")
        XCTAssertEqual(StopReasonName.name(for: 1), "userInitiated")
        XCTAssertEqual(StopReasonName.name(for: 15), "sleep")
        XCTAssertEqual(StopReasonName.name(for: 17), "internalError")
        XCTAssertEqual(StopReasonName.name(for: 99), "unknown(99)")
    }

    func testDW_3_3_PayloadEncoding() throws {
        let on = TelemetryEventPayload.reasserting(on: true, durationMS: nil, reason: "path satisfied",
                                                   interface: "pdp_ip0", physFootprintBytes: 12_345_678)
        let onData = try XCTUnwrap(on.encodeJSON())
        let onDecoded = try JSONDecoder().decode(TelemetryEventPayload.self, from: onData)
        XCTAssertEqual(onDecoded.v, 1)
        XCTAssertEqual(onDecoded.kind, "reasserting")
        XCTAssertEqual(onDecoded.interface, "pdp_ip0")
        XCTAssertEqual(onDecoded.detail, "path satisfied")
        XCTAssertEqual(onDecoded.metrics?["reasserting"], 1)
        XCTAssertNil(onDecoded.metrics?["duration_ms"])
        XCTAssertEqual(onDecoded.metrics?["phys_footprint_bytes"], 12_345_678)

        let off = TelemetryEventPayload.reasserting(on: false, durationMS: 1250, reason: "control stream live",
                                                    interface: "", physFootprintBytes: 12_345_678)
        XCTAssertNil(off.interface)
        XCTAssertEqual(off.metrics?["reasserting"], 0)
        XCTAssertEqual(off.metrics?["duration_ms"], 1250)

        let stop = TelemetryEventPayload.stopTunnel(reasonCode: 1, physFootprintBytes: 9_000_000)
        XCTAssertEqual(stop.kind, "stop_tunnel")
        XCTAssertEqual(stop.detail, "userInitiated")
        XCTAssertEqual(stop.metrics?["stop_reason"], 1)
        XCTAssertEqual(stop.metrics?["phys_footprint_bytes"], 9_000_000)

        let fp = TelemetryEventPayload.footprint(bytes: 8_000_000, interface: "en0", detail: "wake")
        XCTAssertEqual(fp.kind, "footprint")
        XCTAssertEqual(fp.interface, "en0")
        XCTAssertEqual(fp.detail, "wake")
        XCTAssertEqual(fp.metrics?["phys_footprint_bytes"], 8_000_000)
    }

    func testDW_3_3_ReassertDriverTransitionCallback() {
        let sched = FakeScheduler()
        var current: NodeStatus = {
            var s = NodeStatus(backendState: NodeStatus.running)
            var b = NodeStatus.Bridge()
            b.controlLive = false
            b.linkSeq = 1
            b.linkProcessed = 1
            s.bridge = b
            return s
        }()
        var transitions: [(on: Bool, durationMS: Int64?, reason: String)] = []
        let driver = ReassertDriver(
            scheduler: sched,
            interval: 0.5,
            maxDuration: 15,
            status: { current },
            apply: { _ in },
            onTransition: { on, dur, reason in transitions.append((on, dur, reason)) },
            log: { _ in }
        )

        // Baseline: no transition.
        driver.pathChanged(.satisfied, linkSeq: 0)
        XCTAssertTrue(transitions.isEmpty)

        // Roam triggers reasserting = true.
        driver.pathChanged(.satisfied, linkSeq: 1)
        XCTAssertEqual(transitions.count, 1)
        XCTAssertTrue(transitions[0].on)
        XCTAssertNil(transitions[0].durationMS)
        XCTAssertEqual(transitions[0].reason, "path satisfied")

        // Advance 1.5s then become control_live -> reasserting = false with durationMS.
        sched.advance(by: 1.0)
        current.bridge?.controlLive = true
        sched.advance(by: 0.5)
        XCTAssertEqual(transitions.count, 2)
        XCTAssertFalse(transitions[1].on)
        XCTAssertEqual(transitions[1].durationMS, 1500)
        XCTAssertEqual(transitions[1].reason, "control stream live")
    }

    func testWakeFootprintRateLimiter() {
        var limiter = EventRateLimiter(interval: 60)
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)

        // First call emits immediately.
        XCTAssertTrue(limiter.shouldEmit(at: t0))
        // Repeated wakes within 60s are suppressed.
        XCTAssertFalse(limiter.shouldEmit(at: t0.addingTimeInterval(0)))
        XCTAssertFalse(limiter.shouldEmit(at: t0.addingTimeInterval(10)))
        XCTAssertFalse(limiter.shouldEmit(at: t0.addingTimeInterval(59.9)))
        // At 60s it emits again and resets the window.
        XCTAssertTrue(limiter.shouldEmit(at: t0.addingTimeInterval(60)))
        XCTAssertFalse(limiter.shouldEmit(at: t0.addingTimeInterval(90)))
        XCTAssertTrue(limiter.shouldEmit(at: t0.addingTimeInterval(120)))
        // Backward clock jump does not wedge the limiter.
        XCTAssertTrue(limiter.shouldEmit(at: t0.addingTimeInterval(100)))
        XCTAssertFalse(limiter.shouldEmit(at: t0.addingTimeInterval(159)))
        XCTAssertTrue(limiter.shouldEmit(at: t0.addingTimeInterval(160)))
    }
}
