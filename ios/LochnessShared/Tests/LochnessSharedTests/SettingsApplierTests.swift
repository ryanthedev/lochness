import NetworkExtension
import XCTest
@testable import LochnessShared

final class SettingsApplierTests: XCTestCase {
    private let good = json(#"{"v":1,"addresses":["100.64.0.5/32"],"included_routes":[],"excluded_routes":[],"mtu":1280,"dns":null}"#)
    private var sched: FakeScheduler!
    private var target: FakeTarget!
    private var answers: [SettingsAnswer] = []
    private var fd: Int32? = 7
    private var scans = 0
    private var log: LogSink!
    private var applier: SettingsApplier!

    override func setUp() {
        sched = FakeScheduler()
        target = FakeTarget()
        log = LogSink()
        answers = []
        scans = 0
        applier = SettingsApplier(target: target, scheduler: sched, findFD: { [unowned self] in scans += 1; return fd },
                                  answer: { [unowned self] in answers.append($0) }, log: log.f)
    }

    func test_DW_6_1_CompletionAnswersFDOnce() {
        applier.apply(reqID: 3, settingsJSON: good, handle: 2)
        XCTAssertEqual(target.applied.count, 1)
        XCTAssertEqual(target.applied[0]?.ipv4Settings?.addresses, ["100.64.0.5"])
        XCTAssertEqual(answers, [], "waits for the completion")
        target.completions[0](nil)
        XCTAssertEqual(answers, [SettingsAnswer(handle: 2, reqID: 3, fd: 7, error: nil)])
        sched.advance(by: 10)
        XCTAssertEqual(answers.count, 1, "the timer does not answer again")
    }

    func test_DW_6_1_ErrorAnswersItsText() {
        applier.apply(reqID: 4, settingsJSON: good)
        target.completions[0](TestError("bad settings"))
        XCTAssertEqual(answers, [SettingsAnswer(reqID: 4, fd: -1, error: "bad settings")])
        sched.advance(by: 10)
        XCTAssertEqual(answers.count, 1)
    }

    func test_DW_6_1_TimeoutAnswersUnconfirmedWithFD() {
        applier.apply(reqID: 5, settingsJSON: good)
        sched.advance(by: 4.9)
        XCTAssertEqual(answers, [])
        sched.advance(by: 0.1)
        XCTAssertEqual(answers, [SettingsAnswer(reqID: 5, fd: 7, error: "unconfirmed")])
        XCTAssertTrue(log.lines.contains("apply_settings 5: setTunnelNetworkSettings did not complete in 5 s; answering unconfirmed with fd 7"))
    }

    func test_DW_6_1_LateCompletionDropped() {
        applier.apply(reqID: 6, settingsJSON: good)
        sched.advance(by: 5)
        target.completions[0](nil)
        target.completions[0](TestError("late"))
        XCTAssertEqual(answers, [SettingsAnswer(reqID: 6, fd: 7, error: "unconfirmed")])
        XCTAssertEqual(log.lines.filter { $0.contains("late setTunnelNetworkSettings completion dropped") }.count, 2)
    }

    func testTimeoutWithoutFD() {
        fd = nil
        applier.apply(reqID: 7, settingsJSON: good)
        sched.advance(by: 5)
        XCTAssertEqual(answers, [SettingsAnswer(reqID: 7, fd: -1, error: "unconfirmed")])
    }

    func testAppliedWithoutFDAnswersMinusOne() {
        fd = nil
        applier.apply(reqID: 8, settingsJSON: good)
        target.completions[0](nil)
        XCTAssertEqual(answers, [SettingsAnswer(reqID: 8, fd: -1, error: nil)])
        XCTAssertTrue(log.lines.contains("apply_settings 8: settings applied but no utun fd found"))
    }

    func testBadJSONAnsweredAtOnce() {
        applier.apply(reqID: 9, settingsJSON: json(#"{"v":2,"addresses":[]}"#))
        XCTAssertEqual(target.applied.count, 0)
        XCTAssertEqual(answers, [SettingsAnswer(reqID: 9, fd: -1, error: "settings: version 2, want 1")])
        XCTAssertEqual(sched.pendingCount, 0)
    }

    func testEmptyAddressesApplyNil() {
        applier.apply(reqID: 10, settingsJSON: json(#"{"v":1,"addresses":[],"included_routes":[],"excluded_routes":[],"mtu":1280,"dns":null}"#))
        XCTAssertEqual(target.applied.count, 1)
        XCTAssertNil(target.applied[0])
    }

    func testRequestsAreIndependent() {
        applier.apply(reqID: 1, settingsJSON: good)
        applier.apply(reqID: 2, settingsJSON: good)
        target.completions[1](nil)
        sched.advance(by: 5)
        XCTAssertEqual(answers, [SettingsAnswer(reqID: 2, fd: 7, error: nil), SettingsAnswer(reqID: 1, fd: 7, error: "unconfirmed")])
    }

    func testOnceAcrossThreads() {
        let once = Once()
        let wins = UnsafeMutablePointer<Int>.allocate(capacity: 1)
        defer { wins.deallocate() }
        wins.pointee = 0
        let lock = NSLock()
        DispatchQueue.concurrentPerform(iterations: 64) { _ in
            if once.take() { lock.lock(); wins.pointee += 1; lock.unlock() }
        }
        XCTAssertEqual(wins.pointee, 1)
    }
}

final class UtunFinderTests: XCTestCase {
    struct FakeSys: UtunSyscalls {
        var peers: [Int32: (UInt32, UInt32)]
        var ctlID: UInt32?
        var ioctls: Counter
        func peerControl(fd: Int32) -> (family: UInt32, scID: UInt32)? { peers[fd].map { ($0.0, $0.1) } }
        func utunControlID(fd: Int32) -> UInt32? { ioctls.n += 1; return ctlID }
    }
    final class Counter { var n = 0 }

    func test_DW_6_1_FindsUtunFD() {
        let c = Counter()
        // fd 3: a UDP socket (AF_INET), fd 5: another kernel control, fd 9: the utun.
        let sys = FakeSys(peers: [3: (2, 0), 5: (32, 1), 9: (32, 42)], ctlID: 42, ioctls: c)
        XCTAssertEqual(UtunFinder(sys: sys).find(), 9)
        XCTAssertEqual(c.n, 1, "the control id is looked up once")
    }

    func test_DW_6_1_NoneMatches() {
        let c = Counter()
        XCTAssertNil(UtunFinder(sys: FakeSys(peers: [3: (2, 0), 5: (32, 1)], ctlID: 42, ioctls: c)).find())
        XCTAssertNil(UtunFinder(sys: FakeSys(peers: [:], ctlID: 42, ioctls: c)).find())
    }

    func testIoctlFailureRetriedOnNextControl() {
        let c = Counter()
        XCTAssertNil(UtunFinder(sys: FakeSys(peers: [5: (32, 1), 9: (32, 42)], ctlID: nil, ioctls: c)).find())
        XCTAssertEqual(c.n, 2)
    }

    func testRealSyscallsFindNoUtunInTestProcess() {
        // This test process holds no utun: the real calls run over 0...1024
        // and find nothing (getpeername fails on non-sockets).
        XCTAssertNil(UtunFinder().find())
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        defer { close(fds[0]); close(fds[1]) }
        let peer = SystemUtunSyscalls().peerControl(fd: fds[0])
        XCTAssertEqual(peer?.family, UInt32(AF_UNIX))
        XCTAssertNil(SystemUtunSyscalls().utunControlID(fd: fds[0]), "CTLIOCGINFO fails on a unix socket")
    }
}

/// The applier holds its target weakly: the provider owns its applier, so
/// a strong reference was a cycle that kept a stopped provider alive.
final class SettingsApplierWeakTargetTests: XCTestCase {
    private let good = json(#"{"v":1,"addresses":["100.64.0.5/32"],"included_routes":[],"excluded_routes":[],"mtu":1280,"dns":null}"#)

    /// A target that owns its applier, as PacketTunnelProvider does.
    final class OwningTarget: SettingsTarget {
        var applier: SettingsApplier?
        func setTunnelNetworkSettings(_ settings: NEPacketTunnelNetworkSettings?, completion: @escaping (Error?) -> Void) {}
    }

    func testTargetOwningItsApplierIsFreed() {
        weak var probe: OwningTarget?
        weak var applierProbe: SettingsApplier?
        do {
            let t = OwningTarget()
            t.applier = SettingsApplier(target: t, scheduler: FakeScheduler(), findFD: { nil }, answer: { _ in }, log: { _ in })
            probe = t
            applierProbe = t.applier
            XCTAssertNotNil(probe)
        }
        XCTAssertNil(probe, "no cycle: the provider is freed once nothing else holds it")
        XCTAssertNil(applierProbe)
    }

    func testTargetGoneAnsweredOnceAtOnce() {
        let sched = FakeScheduler()
        let log = LogSink()
        var answers: [SettingsAnswer] = []
        var scans = 0
        var target: FakeTarget? = FakeTarget()
        let applier = SettingsApplier(target: target!, scheduler: sched, findFD: { scans += 1; return 7 },
                                      answer: { answers.append($0) }, log: log.f)
        target = nil
        applier.apply(reqID: 11, settingsJSON: good, handle: 3)
        XCTAssertEqual(answers, [SettingsAnswer(handle: 3, reqID: 11, fd: -1, error: SettingsApplier.targetGone)])
        XCTAssertEqual(sched.pendingCount, 0, "no 5 s timer is armed")
        sched.advance(by: 10)
        XCTAssertEqual(answers.count, 1, "exactly once")
        XCTAssertEqual(scans, 0, "no utun scan")
        XCTAssertEqual(log.lines, ["apply_settings 11: the packet tunnel provider is gone; answering failed"])
    }

    func testInFlightRequestStillAnsweredAfterTargetGoes() {
        let sched = FakeScheduler()
        var answers: [SettingsAnswer] = []
        var target: FakeTarget? = FakeTarget()
        let applier = SettingsApplier(target: target!, scheduler: sched, findFD: { 7 }, answer: { answers.append($0) }, log: { _ in })
        applier.apply(reqID: 12, settingsJSON: good)
        target = nil
        sched.advance(by: 5)
        XCTAssertEqual(answers, [SettingsAnswer(reqID: 12, fd: 7, error: "unconfirmed")], "the timer still answers it")
    }
}

final class SettingsRouteTests: XCTestCase {
    func testLiveHandleWithApplierApplies() {
        XCTAssertEqual(SettingsRoute.of(handle: 2, live: 2, hasApplier: true), .apply)
    }

    func testAfterStopRefused() {
        // stopTunnel ran first: the live handle is 0 and the applier is gone.
        XCTAssertEqual(SettingsRoute.of(handle: 2, live: 0, hasApplier: false), .refuse("the tunnel is stopped"))
        XCTAssertEqual(SettingsRoute.of(handle: 2, live: 0, hasApplier: true), .refuse(SettingsRoute.stopped))
    }

    func testReplacedTunnelRefused() {
        // A restart installed tunnel 3's applier; tunnel 2's late request must not apply.
        XCTAssertEqual(SettingsRoute.of(handle: 2, live: 3, hasApplier: true), .refuse(SettingsRoute.stopped))
    }

    func testLiveHandleWithoutApplierRefused() {
        XCTAssertEqual(SettingsRoute.of(handle: 3, live: 3, hasApplier: false), .refuse("the tunnel is not starting"))
    }

    func testNonPositiveHandleRefused() {
        XCTAssertEqual(SettingsRoute.of(handle: 0, live: 0, hasApplier: true), .refuse(SettingsRoute.stopped))
        XCTAssertEqual(SettingsRoute.of(handle: -1, live: -1, hasApplier: true), .refuse(SettingsRoute.stopped))
    }
}
