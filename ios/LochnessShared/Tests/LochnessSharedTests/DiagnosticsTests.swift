import Security
import XCTest
@testable import LochnessShared

/// Device bring-up diagnostics (Phase 7): the bridge fields Go adds to
/// lc_status, the one-line summary, and the hints for a failed fd scan and
/// a Keychain access group the target is not entitled to.
final class DiagnosticsTests: XCTestCase {
    /// lc_status as nebridge writes it after the first path update.
    static let runningDiag = #"{"v":1,"backend_state":"Running","self":{"id":3,"name":"phone","addresses":["100.64.0.5/32"]},"bridge":{"handle":1,"tun_attached":true,"settings_applied":true,"settings_unconfirmed":false,"forget_done":false,"fd_scan_ok":true,"utun_name":"utun4","fd_changes":1,"default_interface":"en0"}}"#

    func test_DW_7_3_DecodesDiagnostics() throws {
        let b = try XCTUnwrap(NodeStatus.decode(json(Self.runningDiag)).bridge)
        XCTAssertEqual(b.fdScanOK, true)
        XCTAssertEqual(b.utunName, "utun4")
        XCTAssertEqual(b.fdChanges, 1)
        XCTAssertEqual(b.defaultInterface, "en0")
        // Before the first scanned answer Go omits fd_scan_ok; a Phase 6
        // status has none of the fields.
        let old = try XCTUnwrap(NodeStatus.decode(json(Golden.state("Starting"))).bridge)
        XCTAssertNil(old.fdScanOK)
        XCTAssertEqual(old.utunName, "")
        XCTAssertEqual(old.fdChanges, 0)
        XCTAssertEqual(old.defaultInterface, "")
    }

    func test_DW_7_3_DiagnosticsLine() throws {
        XCTAssertEqual(Diagnostics.line(for: try NodeStatus.decode(json(Self.runningDiag))),
                       "diagnostics: state Running, registered yes, fd scan ok, utun utun4, fd changes 1, default interface en0")
        XCTAssertEqual(Diagnostics.line(for: try NodeStatus.decode(json(Golden.state("Starting")))),
                       "diagnostics: state Starting, registered no, fd scan not run, utun none, fd changes 0, default interface none")
        let failed = #"{"backend_state":"Starting","bridge":{"fd_scan_ok":false}}"#
        XCTAssertTrue(Diagnostics.line(for: try NodeStatus.decode(json(failed))).contains("fd scan failed"))
        XCTAssertTrue(Diagnostics.line(for: try NodeStatus.decode(json(#"{"backend_state":"Stopped"}"#))).contains("fd scan not run"))
    }

    func testDiagnosticsLogOnlyOnChange() throws {
        let log = LogSink()
        let d = DiagnosticsLog(log: log.f)
        let a = try NodeStatus.decode(json(Golden.state("Starting")))
        let b = try NodeStatus.decode(json(Self.runningDiag))
        d.note(a)
        d.note(a)
        d.note(b)
        d.note(b)
        d.note(a)
        XCTAssertEqual(log.lines.filter { $0.hasPrefix("diagnostics:") }, [Diagnostics.line(for: a), Diagnostics.line(for: b), Diagnostics.line(for: a)])
    }

    /// Phase 8 evidence (M-8.1, M-8.2): the counters decode and form the
    /// roaming line; note logs it on change, a wake (always) every time.
    func testRoamingLine() throws {
        let s = try NodeStatus.decode(json(#"{"backend_state":"Running","bridge":{"link_changes":3,"wakes":1,"rebinds":4,"last_wake_gap_ms":595913,"control_live":true}}"#))
        XCTAssertEqual(Diagnostics.roamingLine(for: s),
                       "roaming: link changes 3, wakes 1, rebinds 4, last_wake_gap_ms 595913, control_live true")
        let none = try NodeStatus.decode(json(#"{"backend_state":"Starting"}"#))
        XCTAssertEqual(Diagnostics.roamingLine(for: none),
                       "roaming: link changes 0, wakes 0, rebinds 0, last_wake_gap_ms none, control_live false")
        let log = LogSink()
        let d = DiagnosticsLog(log: log.f)
        d.note(s)
        d.note(s)
        d.noteRoaming(s, always: false)
        XCTAssertEqual(log.lines.filter { $0.hasPrefix("roaming:") }.count, 1, "unchanged: once")
        d.noteRoaming(s, always: true)
        XCTAssertEqual(log.lines.filter { $0.hasPrefix("roaming:") }.count, 2, "a wake logs it again")
        d.note(none)
        XCTAssertEqual(log.lines.last, Diagnostics.roamingLine(for: none))
    }

    /// A start that times out after a failed fd scan says so; a timeout
    /// with no scan yet or a good one keeps the Phase 6 text.
    func testTimeoutAfterFailedFDScanNamesIt() throws {
        let s = try NodeStatus.decode(json(#"{"backend_state":"Starting","last_error":"utun fd not found","bridge":{"fd_scan_ok":false}}"#))
        XCTAssertEqual(StartDecision.of(s, timedOut: true, timeout: 30),
                       .fail("The tunnel did not come up within 30 s (state Starting): utun fd not found\n" + Diagnostics.fdScanHint))
        let ok = try NodeStatus.decode(json(#"{"backend_state":"Starting","bridge":{"fd_scan_ok":true}}"#))
        XCTAssertEqual(StartDecision.of(ok, timedOut: true, timeout: 30), .fail("The tunnel did not come up within 30 s (state Starting)"))
        XCTAssertEqual(StartDecision.of(s, timedOut: false, timeout: 30), .wait, "a failed scan alone is not terminal: Go retries")
    }

    /// The starter logs lc_status once when the start ends (not on every
    /// poll), and on a failure the diagnostics line too.
    func testStarterLogsDiagnosticsWhenItEnds() throws {
        let t = StarterHarness()
        t.engine.statuses = [Golden.state("Starting"), Self.runningDiag]
        t.start()
        t.sched.advance(by: 0.25)
        XCTAssertEqual(t.log.lines.filter { $0.hasPrefix("diagnostics:") }, [],
                       "on ready the provider logs the diagnostics line (DiagnosticsLog), once")
        XCTAssertEqual(t.log.lines.filter { $0.hasPrefix("lc_status: ") }, ["lc_status: " + Self.runningDiag])
        let f = StarterHarness()
        f.engine.statuses = [#"{"backend_state":"Starting","bridge":{"fd_scan_ok":false}}"#]
        f.start()
        f.sched.advance(by: 30)
        XCTAssertTrue(f.failure?.hasSuffix(Diagnostics.fdScanHint) ?? false, "\(String(describing: f.failure))")
        XCTAssertTrue(f.log.lines.contains { $0.hasPrefix("diagnostics:") && $0.contains("fd scan failed") })
        XCTAssertEqual(try f.container.readLastStatus()?.status?.bridge?.fdScanOK, false, "the app reads the scan result back")
    }

    func testStatusScreenShowsDiagnostics() throws {
        var s = StatusScreen()
        s.vpnChanged(isOn: true)
        let st = try NodeStatus.decode(json(Self.runningDiag))
        s.reply(.status(st), asked: s.epoch)
        XCTAssertEqual(s.diagnostics, Diagnostics.line(for: st))
        s.reply(.error("no reply"), asked: s.epoch)
        XCTAssertNil(s.diagnostics)
        // A failed start's hand-off keeps its diagnostics; one without a
        // status has none.
        s.vpnChanged(isOn: false)
        _ = s.disconnected(last: ContainerFiles.LastStatus(error: "start failed", status: st))
        XCTAssertEqual(s.diagnostics, Diagnostics.line(for: st))
        _ = s.disconnected(last: ContainerFiles.LastStatus(error: "start failed", status: nil))
        XCTAssertNil(s.diagnostics)
        s.reply(.status(st), asked: s.epoch)
        s.forgot()
        XCTAssertNil(s.diagnostics)
    }

    func testKeychainMissingEntitlementHint() {
        let e = LochnessError.keychain("Keychain read of lochness.authkey failed", errSecMissingEntitlement)
        XCTAssertEqual(e.localizedDescription,
                       "Keychain read of lochness.authkey failed (OSStatus -34018): this target is not entitled to the App Group used as the Keychain access group; check APP_GROUP_ID in Developer.xcconfig and that both App IDs have that App Group")
        XCTAssertEqual(LochnessError.keychain("x", errSecInteractionNotAllowed).localizedDescription, "x (OSStatus -25308)")
    }
}

/// A TunnelStarter over the fakes, as TunnelStarterTests builds one.
final class StarterHarness {
    let files = FakeFiles()
    let engine = FakeEngine()
    let sched = FakeScheduler()
    let log = LogSink()
    lazy var container = ContainerFiles(dir: URL(fileURLWithPath: "/group"), files: files)
    lazy var starter = TunnelStarter(engine: engine, files: container, scheduler: sched, log: log.f)
    var results: [Result<TunnelStarter.Outcome, LochnessError>] = []

    init() { engine.files = files }

    func start() { starter.start(configJSON: json("{}")) { [unowned self] in results.append($0) } }

    var failure: String? {
        guard case .failure(let e)? = results.first else { return nil }
        return e.localizedDescription
    }
}
