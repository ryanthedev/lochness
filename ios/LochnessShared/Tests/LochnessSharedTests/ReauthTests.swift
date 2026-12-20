import XCTest
@testable import LochnessShared

/// Plan 4 Phase 9, Re-authenticate: the app's action (DW-9.4) and the
/// extension's one-shot force-reauth start (DW-9.5).
final class ReauthTests: XCTestCase {
    private static let secret = "lnauth-reauth-secret-0123456789"
    private let keychain = FakeKeychain()
    private lazy var store = KeychainStore(service: "com.example.lochness", accessGroup: "group.com.example.lochness", api: keychain)
    private let files = FakeFiles()
    private lazy var container = ContainerFiles(dir: URL(fileURLWithPath: "/group"), files: files)
    private let engine = FakeEngine()
    private let sched = FakeScheduler()
    private let log = LogSink()
    private lazy var starter = TunnelStarter(engine: engine, files: container, scheduler: sched, log: log.f)
    private var results: [Result<TunnelStarter.Outcome, LochnessError>] = []

    private var authKeyItem: Data? { keychain.items["com.example.lochness|group.com.example.lochness|lochness.authkey"] }

    private func form(key: String = ReauthTests.secret) -> ConnectForm {
        var f = ConnectForm(serverURL: "http://192.168.1.10:8080", serverKey: Golden.pinned, hostname: "phone")
        f.reauthKey = key
        return f
    }

    /// The extension's start: the config as startTunnel builds it, then the
    /// starter with the marker state at that moment.
    private func startAsExtension(_ saved: ProviderConfig) throws -> Data {
        var authKey: String?
        if case .found(let d) = try store.get(KeychainStore.authKeyItem) { authKey = String(decoding: d, as: UTF8.self) }
        let token = container.reauthToken()
        let js = try StartConfig.json(saved, authKey: authKey, stateDir: "/group", forgetServer: false, forceReauth: token != nil)
        let drop = AuthKeyDrop(store: store, read: authKey.map { Data($0.utf8) }, log: log.f)
        starter.start(configJSON: js, reauthToken: token, authKey: drop) { [unowned self] in results.append($0) }
        return js
    }

    /// The app's Re-authenticate with the tunnel already off: the request,
    /// then its commit (ReauthFlow's commitAndConnect).
    private func reauthenticate(_ f: inout ConnectForm) throws -> ProviderConfig? {
        guard let r = try f.reauthRequest() else { return nil }
        _ = try r.commit(store: store, files: container)
        f.reauthCommitted(r)
        return r.config
    }

    private func obj(_ d: Data) throws -> [String: Any] { try XCTUnwrap(JSONSerialization.jsonObject(with: d) as? [String: Any]) }

    // MARK: DW-9.4

    func test_DW_9_4_KeyTypedReplacesAuthKeyWritesMarkerAndRestarts() throws {
        _ = try store.put(KeychainStore.authKeyItem, json("lnauth-old"))
        var f = form(key: "  \(ReauthTests.secret)\n")
        XCTAssertTrue(f.canReauthenticate)
        let saved = try XCTUnwrap(try reauthenticate(&f))
        XCTAssertEqual(authKeyItem, json(ReauthTests.secret), "replaced, trimmed")
        XCTAssertEqual(keychain.updates, 1, "through KeychainStore.replace (SecItemUpdate in place)")
        XCTAssertTrue(container.reauthRequested)
        XCTAssertEqual(f.reauthKey, "", "the field is cleared, never shown back")
        XCTAssertEqual(saved, try ProviderConfig(serverURL: "http://192.168.1.10:8080", serverKey: Golden.pinned, hostname: "phone"))

        XCTAssertFalse(String(describing: try XCTUnwrap(try form().reauthRequest())).contains(ReauthTests.secret))
    }

    func test_DW_9_4_EmptyKeyDoesNothing() throws {
        for key in ["", "  \n"] {
            var f = form(key: key)
            XCTAssertFalse(f.canReauthenticate, "the button is disabled")
            XCTAssertNil(try reauthenticate(&f))
        }
        XCTAssertTrue(keychain.queries.isEmpty, "no Keychain call")
        XCTAssertTrue(files.log.isEmpty, "no marker")
        XCTAssertFalse(ConnectForm(try form().config()).canReauthenticate, "a saved configuration never prefills the key")
    }

    func test_DW_9_4_MalformedFormWritesNothing() {
        var f = form()
        f.serverURL = "ftp://x"
        XCTAssertThrowsError(try reauthenticate(&f))
        XCTAssertTrue(keychain.queries.isEmpty)
        XCTAssertFalse(container.reauthRequested)
        XCTAssertEqual(f.reauthKey, ReauthTests.secret, "kept for a retry after the fix")
    }

    func test_DW_9_4_KeychainOrMarkerFailureIsAnError() {
        keychain.forceStatus = errSecInteractionNotAllowed
        var f = form()
        XCTAssertThrowsError(try reauthenticate(&f)) {
            XCTAssertFalse($0.localizedDescription.contains(ReauthTests.secret))
        }
        XCTAssertFalse(container.reauthRequested, "no marker without the key")
        keychain.forceStatus = nil
        files.failWrite = TestError("Operation not permitted")
        XCTAssertThrowsError(try reauthenticate(&f)) {
            XCTAssertEqual($0.localizedDescription, "Could not save the Re-authenticate request: Operation not permitted")
        }
        XCTAssertEqual(f.reauthKey, ReauthTests.secret)
    }

    func test_DW_9_4_StartConfigGoldenWithAndWithoutMarker() throws {
        let saved = try ProviderConfig(serverURL: "http://h:1", serverKey: nil, hostname: "phone")
        let without = try StartConfig.json(saved, authKey: nil, stateDir: "/g", forgetServer: false, forceReauth: false)
        XCTAssertEqual(String(decoding: without, as: UTF8.self), #"{"accept_routes":false,"exit_node":"","hostname":"phone","server_url":"http:\/\/h:1","state_dir":"\/g","v":1}"#)
        let with = try StartConfig.json(saved, authKey: "lnauth-k", stateDir: "/g", forgetServer: false, forceReauth: true)
        XCTAssertEqual(String(decoding: with, as: UTF8.self),
                       #"{"accept_routes":false,"auth_key":"lnauth-k","exit_node":"","force_reauth":true,"hostname":"phone","server_url":"http:\/\/h:1","state_dir":"\/g","v":1}"#,
                       "force_reauth and the key; the saved hostname, unchanged")
        XCTAssertEqual(try obj(with)["hostname"] as? String, try obj(without)["hostname"] as? String)
    }

    func test_DW_9_4_ExtensionSendsForceReauthOnlyWhileMarkerPresent() throws {
        var f = form()
        let saved = try XCTUnwrap(try reauthenticate(&f))
        engine.statuses = [Golden.running]
        let first = try obj(startAsExtension(saved))
        XCTAssertEqual(first["force_reauth"] as? Bool, true)
        XCTAssertEqual(first["auth_key"] as? String, ReauthTests.secret)
        XCTAssertEqual(first["hostname"] as? String, saved.hostname)
        XCTAssertFalse(container.reauthRequested)
        let second = try obj(startAsExtension(saved))
        XCTAssertNil(second["force_reauth"], "consumed: the next start (on demand, say) does not rotate again")
        XCTAssertNil(second["auth_key"], "the key was deleted after the granted re-auth")
    }

    func test_DW_9_4_KeyNeverInLogSavedConfigOrStatusText() throws {
        var f = form()
        let saved = try XCTUnwrap(try reauthenticate(&f))
        let dict = try JSONSerialization.data(withJSONObject: saved.dictionary, options: [.sortedKeys])
        XCTAssertFalse(String(decoding: dict, as: UTF8.self).contains(ReauthTests.secret), "not in the saved ProviderConfig")
        XCTAssertFalse(String(describing: f).contains(ReauthTests.secret), "the form no longer holds it")

        let expired = #"{"v":1,"backend_state":"NeedsAuthKey","warning":"node key expired; run lochness up --force-reauth","self":{"id":3,"name":"phone","node_key":"nodekey:00","addresses":["100.64.0.5/32"]},"bridge":{"handle":1,"tun_attached":true,"settings_applied":true}}"#
        engine.statuses = [Golden.state("Starting"), Golden.running]
        let js = try startAsExtension(saved)
        XCTAssertTrue(String(decoding: js, as: UTF8.self).contains(ReauthTests.secret), "lc_start does get it")
        sched.advance(by: 1)
        guard case .success? = results.first else { return XCTFail("\(results)") }

        var screen = StatusScreen()
        screen.vpnChanged(isOn: true)
        var shown: [String] = []
        for st in [expired, Golden.running] {
            screen.reply(.status(try NodeStatus.decode(json(st))), asked: screen.epoch)
            shown += [screen.summary, screen.warning ?? "", screen.diagnostics ?? ""] + screen.peers
        }
        for line in log.lines + shown {
            XCTAssertFalse(line.contains(ReauthTests.secret), "leaked: \(line)")
        }
        XCTAssertTrue(log.lines.contains("force-reauth granted; marker removed"))
    }

    func test_DW_9_4_ExpiryWarningNamesTheAction() throws {
        let s = try NodeStatus.decode(json(#"{"backend_state":"NeedsAuthKey","warning":"node key expired; run lochness up --force-reauth","bridge":{"start_error":{"kind":"needs_auth_key","message":"backend: node key expired; run lochness up --force-reauth"}}}"#))
        XCTAssertEqual(StatusModel.warning(for: s), StatusModel.expiredText, "the action, not the CLI, and no second 'Enter a pre-auth key' line")
        XCTAssertTrue(StatusModel.expiredText.contains("Re-authenticate"))
        let other = try NodeStatus.decode(json(#"{"backend_state":"NeedsAuthKey","warning":"the server refused the registration (bad key)","bridge":{"start_error":{"kind":"needs_auth_key","message":"m"}}}"#))
        XCTAssertEqual(StatusModel.warning(for: other), "the server refused the registration (bad key)\nEnter a pre-auth key")
        let expiredOtherError = try NodeStatus.decode(json(#"{"backend_state":"Stopped","warning":"node key expired; run lochness up --force-reauth","bridge":{"start_error":{"kind":"state","message":"m"}}}"#))
        XCTAssertEqual(StatusModel.warning(for: expiredOtherError), StatusModel.expiredText + "\nForgetting the server failed; try again")
    }

    // MARK: DW-9.5

    private func reauthStart(_ statuses: [String]) throws {
        _ = try store.put(KeychainStore.authKeyItem, json(ReauthTests.secret))
        try container.requestReauth()
        engine.statuses = statuses
        _ = try startAsExtension(try form().config())
    }

    func test_DW_9_5_MarkerRemovedAfterRunningAndAuthKeyDeleted() throws {
        try reauthStart([Golden.state("Starting"), Golden.running])
        sched.advance(by: 0.1)
        XCTAssertTrue(container.reauthRequested, "kept while Starting")
        XCTAssertNotNil(authKeyItem)
        sched.advance(by: 0.25)
        guard case .success? = results.first else { return XCTFail("\(results)") }
        XCTAssertFalse(container.reauthRequested)
        XCTAssertNil(authKeyItem, "deleted as after a first registration (M-7.3)")
        XCTAssertTrue(log.lines.contains("registered: pre-auth key deleted from the Keychain"))
    }

    // Review finding B: with an exit node stored, Go applies its routes
    // and DNS before control answers (fail closed), so the tunnel is up
    // (ready) while the rotation is still open: ready alone keeps the
    // marker and the key, nothing is logged as granted; the starter keeps
    // reading the status after ready, and a later Running consumes both.
    func test_DW_9_5_TunnelUpBeforeRunningKeepsMarkerUntilRunning() throws {
        let up = Golden.state("Starting", attached: true, applied: true)
        try reauthStart([up, up, Golden.running])
        guard case .success? = results.first else { return XCTFail("\(results)") }
        XCTAssertTrue(container.reauthRequested, "the tunnel up is not the rotation's outcome")
        XCTAssertNotNil(authKeyItem)
        XCTAssertFalse(log.lines.contains { $0.contains("granted") }, "\(log.lines)")
        sched.advance(by: TunnelStarter.watchInterval)
        XCTAssertTrue(container.reauthRequested, "still Starting")
        sched.advance(by: TunnelStarter.watchInterval)
        XCTAssertFalse(container.reauthRequested, "Running after ready: granted")
        XCTAssertNil(authKeyItem, "the key drop runs from the same watch")
        XCTAssertTrue(log.lines.contains("force-reauth granted; marker removed"))
        XCTAssertEqual(sched.pendingCount, 0, "both settled: the watch ends")
    }

    // Finding B: NeedsAuthKey after ready is the refusal (the starter's
    // StartDecision would still say ready: it is not consulted).
    func test_DW_9_5_NeedsAuthKeyAfterReadyRefuses() throws {
        try reauthStart([Golden.state("Starting", attached: true, applied: true),
                         Golden.state("NeedsAuthKey", warning: "invalid auth key", attached: true, applied: true)])
        guard case .success? = results.first else { return XCTFail("\(results)") }
        XCTAssertTrue(container.reauthRequested)
        sched.advance(by: TunnelStarter.watchInterval)
        XCTAssertFalse(container.reauthRequested)
        XCTAssertTrue(log.lines.contains("force-reauth refused (NeedsAuthKey); marker removed"))
        XCTAssertNotNil(authKeyItem, "no registration: the key is kept")
        XCTAssertEqual(sched.pendingCount, 0, "terminal for this handle: no key drop can follow, the watch ends")
    }

    // Finding B: a stop (cancel) before the outcome ends the watch with the
    // marker kept; so does a handle that answers no status, or one that
    // does not decode (logged).
    func test_DW_9_5_WatchEndsOnStopOrNoStatusMarkerKept() throws {
        let up = Golden.state("Starting", attached: true, applied: true)
        try reauthStart([up, up])
        starter.cancel()
        sched.advance(by: TunnelStarter.watchInterval)
        XCTAssertTrue(container.reauthRequested)
        XCTAssertEqual(sched.pendingCount, 0)

        for (statuses, line) in [([up], "lc_status returned nothing for tunnel 1 after it came up"), ([up, "{"], "lc_status after the tunnel came up: ")] {
            starter = TunnelStarter(engine: engine, files: container, scheduler: sched, log: log.f)
            results = []
            engine.statuses = statuses
            _ = try startAsExtension(try form().config())
            guard case .success? = results.first else { return XCTFail("\(results)") }
            if statuses.count == 1 { engine.statuses = [] }
            sched.advance(by: TunnelStarter.watchInterval)
            XCTAssertTrue(container.reauthRequested)
            XCTAssertTrue(log.lines.contains { $0.hasPrefix(line) }, "\(log.lines)")
            XCTAssertEqual(sched.pendingCount, 0)
        }
    }

    // Task 79: what Go shows now for force_reauth without a key (e2e
    // TestP4_DW_9_6_BridgeReauthWithoutKey): NeedsAuthKey, the refusal as
    // the warning, and the needs_auth_key start error. The marker goes
    // (terminal) and the failure names both, as for a key the server refused.
    func test_BL_79_EarlyRefusalWithNeedsAuthKeyState() throws {
        let why = "re-authentication registers a new node key, which needs an auth key; a valid auth key is required to register"
        try reauthStart([#"{"v":1,"backend_state":"NeedsAuthKey","warning":"\#(why)","bridge":{"handle":3,"start_error":{"kind":"needs_auth_key","message":"\#(why)"},"forget_done":false}}"#])
        XCTAssertEqual(failureText, why + "\nEnter a pre-auth key")
        XCTAssertFalse(container.reauthRequested, "terminal: on-demand restarts do not keep failing on it")
        XCTAssertNotNil(authKeyItem, "no registration: nothing to drop")
        XCTAssertTrue(log.lines.contains("force-reauth refused (NeedsAuthKey); marker removed"))
    }

    // Task 95c: a stop from the ready completion itself (cancel before the
    // watch is scheduled) schedules no post-ready lc_status read.
    func test_BL_95_CancelInReadyCompletionSchedulesNoWatch() throws {
        _ = try store.put(KeychainStore.authKeyItem, json(ReauthTests.secret))
        try container.requestReauth()
        engine.statuses = [Golden.state("Starting", attached: true, applied: true)]
        let token = container.reauthToken()
        let js = try StartConfig.json(try form().config(), authKey: ReauthTests.secret, stateDir: "/group", forgetServer: false, forceReauth: true)
        starter.start(configJSON: js, reauthToken: token) { [unowned self] r in
            results.append(r)
            starter.cancel()
        }
        guard case .success? = results.first else { return XCTFail("\(results)") }
        XCTAssertEqual(sched.pendingCount, 0, "cancelled: the watch is never scheduled")
        XCTAssertTrue(container.reauthRequested, "no outcome: the marker is kept")
    }

    func test_DW_9_5_MarkerRemovedAfterRefusedKeyAndKeyKept() throws {
        try reauthStart([Golden.state("NeedsAuthKey", warning: "the server refused the registration (invalid auth key)")])
        XCTAssertEqual(failureText, "the server refused the registration (invalid auth key)")
        XCTAssertFalse(container.reauthRequested, "terminal: the next start does not rotate again")
        XCTAssertNotNil(authKeyItem, "no registration: the key is not deleted")
        XCTAssertTrue(log.lines.contains("force-reauth refused (NeedsAuthKey); marker removed"))
    }

    func test_DW_9_5_MarkerRemovedOnNeedsAuthKeyStartError() throws {
        // force_reauth without a key (e2e TestP4_DW_9_6_BridgeReauthWithoutKey):
        // the needs_auth_key start error alone is the refusal, whatever the
        // state (Go now also shows NeedsAuthKey with it, task 79).
        try reauthStart([Golden.startError("needs_auth_key", message: "re-authentication registers a new node key, which needs an auth key", forgetDone: false)])
        XCTAssertEqual(failureText, "Enter a pre-auth key")
        XCTAssertFalse(container.reauthRequested, "terminal: on-demand restarts do not keep failing on it")
    }

    func test_DW_9_5_MarkerKeptWhenStartFailsBeforeAnyStatus() throws {
        engine.startResult = -5
        try reauthStart([])
        XCTAssertNotNil(failureText)
        XCTAssertTrue(container.reauthRequested, "lc_start refused: the next start tries again")

        results = []
        engine.startResult = 1
        _ = try startAsExtension(try form().config())  // lc_status returns nothing
        XCTAssertEqual(failureText, "lc_status returned nothing for tunnel 1")
        XCTAssertTrue(container.reauthRequested)
        XCTAssertNotNil(authKeyItem)
    }

    func test_DW_9_5_MarkerAndKeyKeptOnTimeoutOtherErrorOrCancel() throws {
        try reauthStart([Golden.state("Starting", lastError: "dial tcp: connection refused")])
        sched.advance(by: 30)
        XCTAssertNotNil(failureText)
        XCTAssertTrue(container.reauthRequested, "a timeout is no outcome")
        XCTAssertNotNil(authKeyItem, "nor deletes the key, so the retry can use it")

        results = []
        engine.statuses = [Golden.startError("server_changed", forgetDone: false)]
        _ = try startAsExtension(try form().config())
        XCTAssertNotNil(failureText)
        XCTAssertTrue(container.reauthRequested, "another terminal error is not the rotation's outcome")

        results = []
        engine.statuses = [Golden.state("Starting")]
        _ = try startAsExtension(try form().config())
        starter.cancel()
        sched.advance(by: 0.25)
        XCTAssertEqual(failureText, "The tunnel was stopped while starting")
        XCTAssertTrue(container.reauthRequested)

        results = []
        starter = TunnelStarter(engine: engine, files: container, scheduler: sched, log: log.f)  // the old one stays cancelled
        engine.statuses = [Golden.running]
        let js = try obj(startAsExtension(try form().config()))
        XCTAssertEqual(js["force_reauth"] as? Bool, true, "still there: this start rotates")
        XCTAssertFalse(container.reauthRequested)
    }

    func test_DW_9_5_OnlyTheStartThatSentForceReauthConsumes() throws {
        try container.requestReauth()  // written after this start's config was built
        engine.statuses = [Golden.running]
        starter.start(configJSON: json("{}")) { [unowned self] in results.append($0) }  // no reauthToken
        guard case .success? = results.first else { return XCTFail("\(results)") }
        XCTAssertTrue(container.reauthRequested)
    }

    func testMarkerRemoveFailureLogged() throws {
        files.failRemove = TestError("busy")
        try reauthStart([Golden.running])
        XCTAssertTrue(log.lines.contains("Could not remove the force-reauth marker: busy"))
        XCTAssertTrue(container.reauthRequested)
    }

    func testAuthKeyDropDeleteFailureLoggedAndRetried() throws {
        _ = try store.put(KeychainStore.authKeyItem, json(ReauthTests.secret))
        let drop = AuthKeyDrop(store: store, read: json(ReauthTests.secret), log: log.f)
        drop.note(try NodeStatus.decode(json(Golden.state("NeedsAuthKey"))))
        XCTAssertTrue(drop.stored, "not registered: kept")
        keychain.forceStatus = errSecInteractionNotAllowed
        drop.note(try NodeStatus.decode(json(Golden.running)))
        XCTAssertTrue(drop.stored)
        XCTAssertTrue(log.lines.contains { $0.hasPrefix("registered, but the pre-auth key could not be deleted: Keychain read of lochness.authkey failed") })
        keychain.forceStatus = nil
        drop.note(try NodeStatus.decode(json(Golden.running)))
        XCTAssertFalse(drop.stored)
        XCTAssertNil(authKeyItem)
        let noKey = AuthKeyDrop(store: store, read: nil, log: log.f)
        keychain.queries = []
        noKey.note(try NodeStatus.decode(json(Golden.running)))
        XCTAssertTrue(keychain.queries.isEmpty, "a start that read no key deletes nothing")
    }

    func testSystemFilesReauthMarker() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("lochness-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let real = ContainerFiles(dir: dir)
        XCTAssertFalse(try real.consumeReauth(token: ""))
        let token = try real.requestReauth()
        XCTAssertEqual(real.reauthToken(), token)
        XCTAssertTrue(FileManager.default.fileExists(atPath: dir.appendingPathComponent("force-reauth").path))
        XCTAssertTrue(try real.consumeReauth(token: token))
        XCTAssertFalse(real.reauthRequested)
    }

    // MARK: review fix round (M1, m2): tokens and the value-checked key drop

    func test_M1_OlderStartNeverConsumesANewerMarker() throws {
        // An outgoing start that itself sent force_reauth (token A) reaches
        // its outcome after the app wrote a new request (token B).
        try container.requestReauth(token: "A")
        engine.statuses = [Golden.state("Starting"), Golden.running]
        _ = try startAsExtension(try form().config())
        try container.requestReauth(token: "B")
        sched.advance(by: 1)
        XCTAssertEqual(container.reauthToken(), "B", "the newer request stays for the next start")
        XCTAssertTrue(log.lines.contains("force-reauth granted; the marker is a newer request, kept"))
    }

    func test_M1_OlderStartNeverDeletesANewerKey() throws {
        _ = try store.put(KeychainStore.authKeyItem, json("lnauth-old"))
        let old = AuthKeyDrop(store: store, read: json("lnauth-old"), log: log.f)
        var f = form()
        _ = try reauthenticate(&f)  // replaces the key while the old start still holds "lnauth-old"
        old.note(try NodeStatus.decode(json(Golden.running)))
        XCTAssertEqual(authKeyItem, json(ReauthTests.secret), "the re-auth key survives the old start's registration")
        XCTAssertFalse(old.stored)
        XCTAssertTrue(log.lines.contains("registered; the pre-auth key in the Keychain is not the one this start read, so it is kept"))
    }

    func test_m2_FailedMarkerRemoveIsRetriedAtTheNextPoll() throws {
        files.failRemove = TestError("busy")
        try reauthStart([Golden.state("Running"), Golden.state("Running"), Golden.running])  // Running, not yet up
        XCTAssertTrue(log.lines.contains("Could not remove the force-reauth marker: busy"))
        XCTAssertTrue(container.reauthRequested)
        files.failRemove = nil
        sched.advance(by: 0.25)
        XCTAssertFalse(container.reauthRequested, "removed by the retry")
    }

    private var failureText: String? {
        guard case .failure(let e)? = results.first else { return nil }
        return e.localizedDescription
    }
}

/// Re-authenticate's order (review fix round M1, M2, m1): nothing is
/// written until the tunnel is fully off.
final class ReauthFlowTests: XCTestCase {
    private let flow = ReauthFlow()
    private let r1 = ReauthRequest(key: "lnauth-1", config: try! ProviderConfig(serverURL: "http://h:1", serverKey: nil, hostname: "phone"))
    private let r2 = ReauthRequest(key: "lnauth-2", config: try! ProviderConfig(serverURL: "http://h:1", serverKey: nil, hostname: "phone"))

    func test_M1_OffCommitsAtOnce() {
        XCTAssertEqual(flow.tap(r1, phase: .off, now: 0), .commitAndConnect(r1))
        XCTAssertFalse(flow.isBusy)
    }

    func test_M1_OnStopsFirstAndCommitsOnlyWhenOff() {
        XCTAssertEqual(flow.tap(r1, phase: .on, now: 0), .disconnect, "nothing is written while the old tunnel runs")
        XCTAssertEqual(flow.disconnected(ok: true, phase: .stopping, now: 1), .none)
        XCTAssertEqual(flow.vpnChanged(phase: .stopping, now: 2), .none)
        XCTAssertEqual(flow.vpnChanged(phase: .off, now: 3), .commitAndConnect(r1))
        XCTAssertEqual(flow.vpnChanged(phase: .off, now: 4), .none, "once")
    }

    func test_M1_FailedStopWritesNothing() {
        XCTAssertEqual(flow.tap(r1, phase: .on, now: 0), .disconnect)
        XCTAssertEqual(flow.disconnected(ok: false, phase: .on, now: 1), .failed(ReauthFlow.stopFailed))
        XCTAssertEqual(flow.vpnChanged(phase: .off, now: 2), .none, "no commit later on an unrelated stop")
    }

    func test_M2_OffEventDuringTheStopIsNotAConnect() {
        XCTAssertEqual(flow.tap(r1, phase: .on, now: 0), .disconnect)
        XCTAssertEqual(flow.vpnChanged(phase: .off, now: 1), .none, "the disconnect has not returned: no connect it could then stop")
        XCTAssertEqual(flow.disconnected(ok: true, phase: .off, now: 2), .commitAndConnect(r1), "the result reports the phase")
    }

    func test_M2_TapWhileDisconnectingWaits() {
        XCTAssertEqual(flow.tap(r1, phase: .stopping, now: 0), .none)
        XCTAssertEqual(flow.vpnChanged(phase: .off, now: 1), .commitAndConnect(r1))
    }

    func test_M2_CancelDropsThePendingConnect() {
        _ = flow.tap(r1, phase: .on, now: 0)
        _ = flow.disconnected(ok: true, phase: .stopping, now: 1)
        flow.cancel()  // Forget server, or the user's Connect/Disconnect
        XCTAssertEqual(flow.vpnChanged(phase: .off, now: 2), .none)
        _ = flow.tap(r1, phase: .on, now: 3)
        flow.cancel()
        XCTAssertEqual(flow.disconnected(ok: true, phase: .off, now: 4), .none, "a stop that returns after a cancel connects nothing")
    }

    func test_m1_WaitIsBoundedAndOnKeepsWaiting() {
        _ = flow.tap(r1, phase: .stopping, now: 0)
        XCTAssertEqual(flow.vpnChanged(phase: .on, now: 10), .none, "a stale on before the stop shows: keep waiting")
        XCTAssertEqual(flow.vpnChanged(phase: .off, now: 61), .failed(ReauthFlow.timedOut))
        XCTAssertFalse(flow.isBusy)
        XCTAssertEqual(flow.vpnChanged(phase: .off, now: 62), .none, "a later unrelated stop connects nothing")
    }

    func testSecondTapReplacesTheRequest() {
        _ = flow.tap(r1, phase: .on, now: 0)
        XCTAssertEqual(flow.tap(r2, phase: .on, now: 1), .none, "one disconnect")
        XCTAssertEqual(flow.disconnected(ok: true, phase: .stopping, now: 2), .none)
        XCTAssertEqual(flow.tap(r1, phase: .stopping, now: 3), .none)
        XCTAssertEqual(flow.vpnChanged(phase: .off, now: 4), .commitAndConnect(r1))
    }

    func testPhaseOfStatus() {
        XCTAssertEqual(VPNPhase(.connected), .on)
        XCTAssertEqual(VPNPhase(.connecting), .on)
        XCTAssertEqual(VPNPhase(.reasserting), .on)
        XCTAssertEqual(VPNPhase(.disconnecting), .stopping)
        XCTAssertEqual(VPNPhase(.disconnected), .off)
        XCTAssertEqual(VPNPhase(.invalid), .off)
    }

    func testCommitWritesKeyThenTokenMarker() throws {
        let kc = FakeKeychain()
        let store = KeychainStore(service: "s", accessGroup: "g", api: kc)
        let files = FakeFiles()
        let c = ContainerFiles(dir: URL(fileURLWithPath: "/g"), files: files)
        let token = try r1.commit(store: store, files: c)
        XCTAssertEqual(kc.items["s|g|lochness.authkey"], Data("lnauth-1".utf8))
        XCTAssertEqual(c.reauthToken(), token)
        XCTAssertFalse(token.isEmpty)
        files.files[ContainerFiles.reauthMarkerName] = nil
        files.files["force-reauth"] = Data()
        XCTAssertEqual(c.reauthToken(), "", "an empty marker still counts")
    }
}
