import Foundation

/// A bounded, persistent log file in the App Group container (`tunnel.log`)
/// shared between the Packet Tunnel extension and the app. Survives extension
/// restarts and Jetsam kills so daily-driver lifecycle events (`startTunnel`,
/// `stopTunnel`, `reasserting`, `link change`, `wake`) can be copied straight
/// from the app without USB + Console.app. Never logs secrets.
public final class DebugLog {
    public static let fileName = "tunnel.log"
    public static let defaultMaxBytes = 64 * 1024

    private let url: URL
    private let files: FileLayer
    private let maxBytes: Int
    private let now: () -> Date
    private let lock = NSLock()
    private let formatter: DateFormatter
    private var loaded = false
    private var buffer = Data()

    public init(dir: URL, files: FileLayer = SystemFiles(), maxBytes: Int = DebugLog.defaultMaxBytes,
                now: @escaping () -> Date = Date.init) {
        self.url = dir.appendingPathComponent(DebugLog.fileName)
        self.files = files
        self.maxBytes = max(1024, maxBytes)
        self.now = now
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(secondsFromGMT: 0)
        f.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        self.formatter = f
    }

    /// Appends one timestamped line, trimming the oldest half on a newline
    /// boundary when the buffer exceeds `maxBytes`. Normal appends write only
    /// the new line; full atomic rewrites happen only when trimming.
    /// Errors are ignored so logging never disrupts the tunnel.
    public func append(_ line: String) {
        lock.lock()
        defer { lock.unlock() }
        loadIfNeededLocked()
        let stamp = formatter.string(from: now())
        let clean = line.replacingOccurrences(of: "\r", with: " ").replacingOccurrences(of: "\n", with: " | ")
        let lineData = Data("\(stamp)Z \(clean)\n".utf8)
        buffer.append(lineData)
        if buffer.count > maxBytes {
            trimLocked()
            try? files.write(buffer, to: url)
        } else {
            try? files.append(lineData, to: url)
        }
    }

    /// Reads the persisted log from disk (safe to call from the app process
    /// while the extension writes atomically).
    public func read() -> String {
        guard files.exists(url), let data = try? files.read(url) else { return "" }
        return String(decoding: data, as: UTF8.self)
    }

    /// Clears the persisted log.
    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        loaded = true
        buffer = Data()
        try? files.remove(url)
    }

    private func loadIfNeededLocked() {
        guard !loaded else { return }
        loaded = true
        if files.exists(url), let existing = try? files.read(url) {
            buffer = existing
            trimLocked()
        }
    }

    private func trimLocked() {
        guard buffer.count > maxBytes else { return }
        let keepTarget = maxBytes / 2
        let dropCount = buffer.count - keepTarget
        let slice = buffer[dropCount...]
        if let nl = slice.firstIndex(of: 0x0A) { // '\n'
            let after = buffer.index(after: nl)
            buffer = Data(buffer[after...])
        } else {
            buffer = Data(slice)
        }
    }
}

/// Formats a redacted, paste-ready debug report for the app's Copy Debug
/// Report button.
public enum DebugReport {
    public static func format(summary: String, vpnStatus: String, onDemand: String, warning: String?,
                              error: String?, diagnostics: String?, peers: [String], log: String) -> String {
        var out: [String] = [
            "=== lochness debug report ===",
            "vpn_status: \(vpnStatus)",
            "on_demand: \(onDemand)",
            "summary: \(summary)",
        ]
        if let diagnostics, !diagnostics.isEmpty { out.append(diagnostics) }
        if let warning, !warning.isEmpty { out.append("warning: \(warning)") }
        if let error, !error.isEmpty { out.append("error: \(error)") }
        if !peers.isEmpty {
            out.append("peers (\(peers.count)):")
            out.append(contentsOf: peers.map { "  " + $0 })
        }
        out.append("--- tunnel.log ---")
        out.append(log.isEmpty ? "(empty)" : log.trimmingCharacters(in: .newlines))
        return out.joined(separator: "\n")
    }
}
