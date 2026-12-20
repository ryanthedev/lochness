import XCTest
@testable import LochnessShared

final class DebugLogTests: XCTestCase {
    private final class MemFiles: FileLayer {
        var map: [URL: Data] = [:]
        var writeCount = 0
        var appendCount = 0
        func exists(_ url: URL) -> Bool { map[url] != nil }
        func write(_ data: Data, to url: URL) throws {
            writeCount += 1
            map[url] = data
        }
        func append(_ data: Data, to url: URL) throws {
            appendCount += 1
            var existing = map[url] ?? Data()
            existing.append(data)
            map[url] = existing
        }
        func read(_ url: URL) throws -> Data {
            guard let d = map[url] else { throw LochnessError.file("missing") }
            return d
        }
        func remove(_ url: URL) throws { map.removeValue(forKey: url) }
    }

    func testAppendReadClearAndRingTrim() {
        let files = MemFiles()
        let dir = URL(fileURLWithPath: "/tmp/lochness-debuglog-test")
        var t = Date(timeIntervalSince1970: 1_700_000_000)
        let log = DebugLog(dir: dir, files: files, maxBytes: 1024, now: {
            t = t.addingTimeInterval(1)
            return t
        })

        XCTAssertEqual(log.read(), "")
        log.append("startTunnel")
        log.append("line with\nnewline")
        let initial = log.read()
        XCTAssertTrue(initial.contains("startTunnel"))
        XCTAssertTrue(initial.contains("line with | newline"))
        XCTAssertEqual(files.writeCount, 0, "normal appends should not rewrite the whole file")
        XCTAssertEqual(files.appendCount, 2)

        // Exceed 1024 bytes: oldest lines are trimmed on a newline boundary.
        for i in 0..<40 {
            log.append("entry-\(i)-" + String(repeating: "x", count: 40))
        }
        XCTAssertGreaterThan(files.writeCount, 0, "trim should rewrite atomically")
        XCTAssertLessThan(files.writeCount, 10, "only trim boundaries should rewrite")
        let trimmed = log.read()
        XCTAssertLessThanOrEqual(trimmed.utf8.count, 1024)
        XCTAssertFalse(trimmed.contains("startTunnel"), "oldest entry trimmed")
        XCTAssertTrue(trimmed.contains("entry-39-"), "newest entry preserved")

        // A second DebugLog instance picks up persisted lines.
        let reloaded = DebugLog(dir: dir, files: files, maxBytes: 1024, now: { t })
        reloaded.append("after-restart")
        XCTAssertTrue(reloaded.read().contains("entry-39-"))
        XCTAssertTrue(reloaded.read().contains("after-restart"))

        reloaded.clear()
        XCTAssertEqual(reloaded.read(), "")
    }

    func testDebugReportFormat() {
        let report = DebugReport.format(
            summary: "Running  iphone  10.213.0.3/32",
            vpnStatus: "connected",
            onDemand: "Wi-Fi and cellular",
            warning: "exit node missing",
            error: nil,
            diagnostics: "diagnostics: state Running",
            peers: ["mac  10.213.0.1/32  direct 192.168.1.10:41641"],
            log: "2026-11-27 12:00:00.000Z startTunnel\n"
        )
        XCTAssertTrue(report.contains("=== lochness debug report ==="))
        XCTAssertTrue(report.contains("vpn_status: connected"))
        XCTAssertTrue(report.contains("on_demand: Wi-Fi and cellular"))
        XCTAssertTrue(report.contains("warning: exit node missing"))
        XCTAssertTrue(report.contains("peers (1):"))
        XCTAssertTrue(report.contains("startTunnel"))
    }
}
