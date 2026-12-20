import XCTest
@testable import LochnessShared

final class ForgetTests: XCTestCase {
    private let files = FakeFiles()
    private lazy var c = ContainerFiles(dir: URL(fileURLWithPath: "/group"), files: files)

    func test_DW_6_5_MarkerWrittenThenConsumedOnlyWhenDone() throws {
        XCTAssertFalse(c.forgetRequested)
        try c.requestForget()
        XCTAssertTrue(c.forgetRequested)
        XCTAssertFalse(try c.consumeForget(forgetDone: false), "kept while forget_done is false (a failed Save)")
        XCTAssertTrue(c.forgetRequested)
        XCTAssertTrue(try c.consumeForget(forgetDone: true))
        XCTAssertFalse(c.forgetRequested, "then false")
        XCTAssertFalse(try c.consumeForget(forgetDone: true), "nothing left to remove")
    }

    func test_DW_6_5_ForgetClearsFieldAndSavedKey() throws {
        var form = ConnectForm(serverURL: "http://h:1", serverKey: Golden.pinned, hostname: "phone")
        let saved = try form.config()
        XCTAssertEqual(saved.serverKey, Golden.pinned)
        try c.writeLastStatus(error: "old failure", statusJSON: nil)
        let next = try form.forget(saved: saved, files: c)
        XCTAssertEqual(form.serverKey, "")
        XCTAssertNil(next?.serverKey)
        XCTAssertEqual(next?.serverURL, "http://h:1")
        XCTAssertNil(try c.readLastStatus(), "last-status.json removed")
        XCTAssertTrue(c.forgetRequested)
        XCTAssertNil(try form.forget(saved: nil, files: c), "no saved config: still marks")
    }

    func testForgetWithoutPermission() {
        files.failWrite = TestError("Operation not permitted")
        var form = ConnectForm()
        XCTAssertThrowsError(try form.forget(saved: nil, files: c)) {
            XCTAssertEqual($0.localizedDescription, "Could not save the Forget server request: Operation not permitted")
        }
    }

    func testRemoveFailures() throws {
        try c.requestForget()
        files.failRemove = TestError("busy")
        XCTAssertThrowsError(try c.consumeForget(forgetDone: true)) {
            XCTAssertEqual($0.localizedDescription, "Could not remove the forget-server marker: busy")
        }
        XCTAssertThrowsError(try c.removeLastStatus())
    }

    func testLastStatusErrors() throws {
        files.files[ContainerFiles.lastStatusName] = json("{}")
        XCTAssertThrowsError(try c.readLastStatus()) { XCTAssertEqual($0.localizedDescription, "last-status.json: no error text") }
        files.failWrite = TestError("disk full")
        XCTAssertThrowsError(try c.writeLastStatus(error: "e", statusJSON: nil)) {
            XCTAssertEqual($0.localizedDescription, "Could not write last-status.json: disk full")
        }
    }

    func testConnectFormFromSaved() throws {
        let c = try ProviderConfig(serverURL: "http://h:1", serverKey: Golden.pinned, hostname: "p")
        XCTAssertEqual(ConnectForm(c), ConnectForm(serverURL: "http://h:1", serverKey: Golden.pinned, hostname: "p"))
        XCTAssertThrowsError(try ConnectForm(serverURL: "http://h:1", serverKey: "mkey:bad").config(), "malformed key refused before saving")
    }

    func testSystemFilesRoundTrip() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("lochness-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let real = ContainerFiles(dir: dir)
        try real.requestForget()
        XCTAssertTrue(real.forgetRequested)
        XCTAssertTrue(try real.consumeForget(forgetDone: true))
        try real.removeLastStatus()  // missing is fine
        try real.writeLastStatus(error: "e", statusJSON: json(Golden.running))
        XCTAssertEqual(try real.readLastStatus()?.status?.backendState, "Running")
        try real.removeLastStatus()
        XCTAssertNil(try real.readLastStatus())
    }
}

final class TunnelStarterTests: XCTestCase {
    private let files = FakeFiles()
    private let engine = FakeEngine()
    private let sched = FakeScheduler()
    private let log = LogSink()
    private lazy var container = ContainerFiles(dir: URL(fileURLWithPath: "/group"), files: files)
    private lazy var starter = TunnelStarter(engine: engine, files: container, scheduler: sched, log: log.f)
    private var results: [Result<TunnelStarter.Outcome, LochnessError>] = []

    override func setUp() { engine.files = files }

    private func start() { starter.start(configJSON: json("{}")) { [unowned self] in results.append($0) } }

    private var failure: String? {
        guard case .failure(let e)? = results.first else { return nil }
        return e.localizedDescription
    }

    func test_DW_6_5_ReadyOnAttachedAndApplied() throws {
        try container.writeLastStatus(error: "old", statusJSON: nil)
        engine.statuses = [Golden.state("Starting"), Golden.state("Starting", attached: true), Golden.running]
        start()
        XCTAssertEqual(results.count, 0)
        sched.advance(by: 0.5)
        XCTAssertEqual(results.count, 1)
        guard case .success(let o)? = results.first else { return XCTFail("\(results)") }
        XCTAssertEqual(o.handle, 1)
        XCTAssertFalse(o.unconfirmed)
        XCTAssertEqual(engine.stopped, [])
        XCTAssertNil(try container.readLastStatus(), "deleted at a successful start")
    }

    func test_DW_6_5_ReadyUnconfirmedLogsWarning() {
        engine.statuses = [Golden.state("Running", attached: true, unconfirmed: true)]
        start()
        guard case .success(let o)? = results.first else { return XCTFail("\(results)") }
        XCTAssertTrue(o.unconfirmed)
        XCTAssertTrue(log.lines.contains { $0.hasPrefix("warning: the tunnel settings are unconfirmed") })
    }

    func test_DW_6_5_KeyChangeWaitsForTimeoutThenFailsWithOfferedKey() throws {
        engine.statuses = [Golden.keyChange]
        start()
        sched.advance(by: 29.9)
        XCTAssertEqual(results.count, 0, "a key-change warning is not terminal")
        sched.advance(by: 0.2)
        let want = "The tunnel did not come up within 30 s (state Starting):\n" + Golden.keyWarning +
            "\nOffered server key: " + Golden.offered + "\nIf you trust it, enter it as Server key and connect."
        XCTAssertEqual(failure, want)
        XCTAssertEqual(engine.stopped, [1])
        XCTAssertEqual(engine.events.last, "stop; files: write last-status.json", "last-status.json is written before lc_stop")
        let last = try XCTUnwrap(container.readLastStatus())
        XCTAssertEqual(last.error, want)
        XCTAssertEqual(last.status?.offeredServerKey, Golden.offered)
    }

    func test_DW_6_5_TerminalStartErrorFailsAtOnce() throws {
        engine.statuses = [Golden.state("Starting"), Golden.startError("server_changed", forgetDone: false)]
        start()
        sched.advance(by: 0.25)
        XCTAssertEqual(failure, "This phone is registered with another server: enter that server's key, or tap Forget server and connect again")
        XCTAssertEqual(engine.events.last, "stop; files: write last-status.json")
        XCTAssertEqual(try container.readLastStatus()?.status?.bridge?.startError?.kind, "server_changed")
    }

    func test_DW_6_5_NeedsAuthKeyIsTerminal() {
        engine.statuses = [Golden.state("NeedsAuthKey", warning: "the server wants an auth key")]
        start()
        XCTAssertEqual(failure, "the server wants an auth key")
        engine.statuses = [Golden.state("NeedsAuthKey")]
        results = []
        start()
        XCTAssertEqual(failure, "The node needs a pre-auth key")
    }

    func test_DW_6_5_TimeoutWithoutWarning() {
        engine.statuses = [Golden.state("Starting", lastError: "dial tcp: connection refused")]
        start()
        sched.advance(by: 30)
        XCTAssertEqual(failure, "The tunnel did not come up within 30 s (state Starting): dial tcp: connection refused")
        results = []
        engine.statuses = [Golden.state("Starting")]
        start()
        sched.advance(by: 30)
        XCTAssertEqual(failure, "The tunnel did not come up within 30 s (state Starting)")
    }

    func test_DW_6_5_ForgetMarkerConsumedOnlyWhenDone() throws {
        try container.requestForget()
        engine.statuses = [Golden.state("Starting", forgetDone: false)]
        start()
        sched.advance(by: 1)
        XCTAssertTrue(container.forgetRequested, "kept while forget_done is false")
        engine.statuses = [Golden.state("Starting", forgetDone: true), Golden.startError("needs_auth_key", forgetDone: true)]
        sched.advance(by: 0.25)
        XCTAssertFalse(container.forgetRequested, "removed once forget_done, even though a start error follows")
        sched.advance(by: 0.25)
        XCTAssertEqual(failure, "Enter a pre-auth key")
        XCTAssertTrue(log.lines.contains("forget-server done; marker removed"))
    }

    func testCancelWhileStartingWritesNoLastStatus() throws {
        engine.statuses = [Golden.state("Starting")]
        start()
        sched.advance(by: 1)
        starter.cancel()
        engine.stop(1)  // the provider stops the handle; status would now be nil
        engine.statuses = []
        sched.advance(by: 0.25)
        XCTAssertEqual(failure, "The tunnel was stopped while starting")
        XCTAssertEqual(results.count, 1)
        XCTAssertNil(try container.readLastStatus(), "a stop is not a failed start")
        XCTAssertEqual(engine.stopped, [1], "the starter does not stop it again")
        XCTAssertEqual(sched.pendingCount, 0)
        sched.advance(by: 60)
        XCTAssertEqual(results.count, 1)
    }

    func testCancelAfterReadyDoesNothing() {
        engine.statuses = [Golden.running]
        start()
        starter.cancel()
        sched.advance(by: 60)
        XCTAssertEqual(results.count, 1)
        guard case .success? = results.first else { return XCTFail("\(results)") }
    }

    func testStartCodeRefused() throws {
        engine.startResult = -3
        start()
        XCTAssertEqual(failure, "lc_start failed: not valid in this state (LC_ESTATE)")
        XCTAssertEqual(engine.stopped, [], "no handle to stop")
        XCTAssertEqual(try container.readLastStatus()?.error, "lc_start failed: not valid in this state (LC_ESTATE)")
    }

    func testStatusMissingOrMalformed() {
        engine.statuses = []
        start()
        XCTAssertEqual(failure, "lc_status returned nothing for tunnel 1")
        XCTAssertEqual(engine.stopped, [1])
        results = []
        engine.statuses = ["{}"]
        start()
        XCTAssertEqual(failure, "lc_status: status: missing field backend_state")
    }

    func testLastStatusWriteFailureStillFails() {
        files.failWrite = TestError("no space")
        engine.statuses = [Golden.startError("state")]
        start()
        XCTAssertEqual(failure, "Forgetting the server failed; try again")
        XCTAssertEqual(engine.stopped, [1])
        XCTAssertTrue(log.lines.contains("Could not write last-status.json: no space"))
    }

    func testFileErrorsOnReadyAreLogged() throws {
        try container.requestForget()
        files.failRemove = TestError("busy")
        engine.statuses = [Golden.state("Running", attached: true, applied: true, forgetDone: true)]
        start()
        guard case .success? = results.first else { return XCTFail("\(results)") }
        XCTAssertTrue(log.lines.contains("Could not remove the forget-server marker: busy"))
        XCTAssertTrue(log.lines.contains("Could not remove last-status.json: busy"))
    }

    func testStatusWithoutOrWithSparseBridge() throws {
        let none = try NodeStatus.decode(json(#"{"backend_state":"Starting"}"#))
        XCTAssertEqual(StartDecision.of(none, timedOut: false, timeout: 30), .wait)
        XCTAssertEqual(StartDecision.of(none, timedOut: true, timeout: 30), .fail("The tunnel did not come up within 30 s (state Starting)"))
        let sparse = try NodeStatus.decode(json(#"{"backend_state":"Starting","bridge":{}}"#))
        XCTAssertEqual(sparse.bridge, NodeStatus.Bridge(), "missing bridge fields read as false")
        XCTAssertThrowsError(try NodeStatus.decode(json(#"{"backend_state":"Starting","bridge":{"tun_attached":"yes"}}"#)))
    }

    func testCodes() {
        XCTAssertEqual((-5...(-1)).map(LCCode.text), ["internal error (LC_EINTERNAL)", "callbacks not registered (LC_ENOCALLBACKS)",
                                                     "not valid in this state (LC_ESTATE)", "unknown or stopped handle (LC_ENOHANDLE)",
                                                     "invalid argument or config (LC_EINVAL)"])
        XCTAssertEqual(LCCode.text(-9), "error -9")
    }

    func testQueueSchedulerRunsWork() {
        let s = QueueScheduler(queue: DispatchQueue(label: "t"))
        let done = expectation(description: "ran")
        let t0 = s.now
        s.after(0) { done.fulfill() }
        wait(for: [done], timeout: 5)
        XCTAssertGreaterThanOrEqual(s.now, t0)
    }
}
