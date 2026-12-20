import Foundation
import NetworkExtension
@testable import LochnessShared

/// A scheduler driven by advance(by:); nothing runs on its own.
final class FakeScheduler: Scheduler {
    private(set) var now: TimeInterval = 0
    private var pending: [(at: TimeInterval, seq: Int, work: () -> Void)] = []
    private var seq = 0

    func after(_ seconds: TimeInterval, _ work: @escaping () -> Void) {
        seq += 1
        pending.append((now + seconds, seq, work))
    }

    var pendingCount: Int { pending.count }

    /// Runs every work due by now + seconds, in time order.
    func advance(by seconds: TimeInterval) {
        let end = now + seconds
        while let next = pending.filter({ $0.at <= end }).min(by: { ($0.at, $0.seq) < ($1.at, $1.seq) }) {
            pending.removeAll { $0.seq == next.seq }
            now = next.at
            next.work()
        }
        now = end
    }
}

final class FakeTarget: SettingsTarget {
    var applied: [NEPacketTunnelNetworkSettings?] = []
    var completions: [(Error?) -> Void] = []
    func setTunnelNetworkSettings(_ settings: NEPacketTunnelNetworkSettings?, completion: @escaping (Error?) -> Void) {
        applied.append(settings)
        completions.append(completion)
    }
}

struct TestError: LocalizedError {
    var errorDescription: String?
    init(_ s: String) { errorDescription = s }
}

final class FakeKeychain: KeychainAPI {
    var items: [String: Data] = [:]  // "service|group|account"
    var queries: [[String: Any]] = []
    var forceStatus: OSStatus?

    static func key(_ q: [String: Any]) -> String {
        "\(q[kSecAttrService as String] ?? "")|\(q[kSecAttrAccessGroup as String] ?? "")|\(q[kSecAttrAccount as String] ?? "")"
    }

    func add(_ q: [String: Any]) -> OSStatus {
        queries.append(q)
        if let s = forceStatus { return s }
        let k = FakeKeychain.key(q)
        if items[k] != nil { return errSecDuplicateItem }
        items[k] = q[kSecValueData as String] as? Data
        return errSecSuccess
    }

    func copyMatching(_ q: [String: Any]) -> (OSStatus, Data?) {
        queries.append(q)
        if let s = forceStatus { return (s, nil) }
        guard let d = items[FakeKeychain.key(q)] else { return (errSecItemNotFound, nil) }
        return (errSecSuccess, d)
    }

    func delete(_ q: [String: Any]) -> OSStatus {
        queries.append(q)
        if let s = forceStatus { return s }
        return items.removeValue(forKey: FakeKeychain.key(q)) == nil ? errSecItemNotFound : errSecSuccess
    }

    var updates = 0

    func update(_ q: [String: Any], _ attrs: [String: Any]) -> OSStatus {
        queries.append(q)
        updates += 1
        if let s = forceStatus { return s }
        let k = FakeKeychain.key(q)
        guard items[k] != nil else { return errSecItemNotFound }
        items[k] = attrs[kSecValueData as String] as? Data
        return errSecSuccess
    }
}

final class FakeFiles: FileLayer {
    var files: [String: Data] = [:]
    var failWrite: Error?
    var failRemove: Error?
    var log: [String] = []  // "write name" / "remove name"

    func exists(_ url: URL) -> Bool { files[url.lastPathComponent] != nil }
    func write(_ data: Data, to url: URL) throws {
        if let e = failWrite { throw e }
        log.append("write \(url.lastPathComponent)")
        files[url.lastPathComponent] = data
    }
    func read(_ url: URL) throws -> Data {
        guard let d = files[url.lastPathComponent] else { throw TestError("no such file") }
        return d
    }
    func remove(_ url: URL) throws {
        if let e = failRemove { throw e }
        log.append("remove \(url.lastPathComponent)")
        files.removeValue(forKey: url.lastPathComponent)
    }
}

final class FakeEngine: NodeEngine {
    var startResult: Int32 = 1
    var startedWith: [Data] = []
    var statuses: [String] = []  // served in order; the last repeats
    var stopped: [Int32] = []
    var events: [String] = []
    weak var files: FakeFiles?

    func start(configJSON: Data) -> Int32 {
        startedWith.append(configJSON)
        events.append("start")
        return startResult
    }

    func status(_ h: Int32) -> Data? {
        guard let s = statuses.first else { return nil }
        if statuses.count > 1 { statuses.removeFirst() }
        return Data(s.utf8)
    }

    func stop(_ h: Int32) {
        stopped.append(h)
        events.append("stop; files: \((files?.log ?? []).joined(separator: ","))")
    }
}

final class LogSink {
    var lines: [String] = []
    lazy var f: LogFunc = { [unowned self] in self.lines.append($0) }
}

func json(_ s: String) -> Data { Data(s.utf8) }
