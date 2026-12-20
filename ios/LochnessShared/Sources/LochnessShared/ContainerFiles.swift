import Foundation

/// The file calls on the App Group container (a protocol, so tests fake it).
public protocol FileLayer {
    func exists(_ url: URL) -> Bool
    /// Writes atomically (a temporary file renamed over url).
    func write(_ data: Data, to url: URL) throws
    /// Appends bytes to url, creating it if missing.
    func append(_ data: Data, to url: URL) throws
    func read(_ url: URL) throws -> Data
    /// Removes url; a missing file is not an error.
    func remove(_ url: URL) throws
}

public extension FileLayer {
    func append(_ data: Data, to url: URL) throws {
        var existing = exists(url) ? ((try? read(url)) ?? Data()) : Data()
        existing.append(data)
        try write(existing, to: url)
    }
}

public struct SystemFiles: FileLayer {
    public init() {}
    public func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }
    public func write(_ data: Data, to url: URL) throws { try data.write(to: url, options: .atomic) }
    public func append(_ data: Data, to url: URL) throws {
        if !exists(url) {
            try write(data, to: url)
            return
        }
        let fh = try FileHandle(forWritingTo: url)
        defer { try? fh.close() }
        try fh.seekToEnd()
        try fh.write(contentsOf: data)
    }
    public func read(_ url: URL) throws -> Data { try Data(contentsOf: url) }
    public func remove(_ url: URL) throws {
        do {
            try FileManager.default.removeItem(at: url)
        } catch CocoaError.fileNoSuchFile {
            return
        }
    }
}

/// The App Group container's lochness files: the forget-server and
/// force-reauth markers the app writes and the extension consumes, and
/// last-status.json, the extension's hand-off of a failed start to the app.
public struct ContainerFiles {
    public static let forgetMarkerName = "forget-server"
    public static let reauthMarkerName = "force-reauth"
    public static let lastStatusName = "last-status.json"

    public let dir: URL
    let files: FileLayer

    public init(dir: URL, files: FileLayer = SystemFiles()) { (self.dir, self.files) = (dir, files) }

    var forgetMarker: URL { dir.appendingPathComponent(ContainerFiles.forgetMarkerName) }
    var lastStatus: URL { dir.appendingPathComponent(ContainerFiles.lastStatusName) }
    var reauthMarker: URL { dir.appendingPathComponent(ContainerFiles.reauthMarkerName) }

    // MARK: forget-server

    /// The app's Forget server: the next start forgets once.
    public func requestForget() throws {
        do {
            try files.write(Data(), to: forgetMarker)
        } catch {
            throw LochnessError.file("Could not save the Forget server request: \(error.localizedDescription)")
        }
    }

    public var forgetRequested: Bool { files.exists(forgetMarker) }

    /// The extension's consume step after lc_start: the marker goes only once
    /// Go saved the forgotten state (forget_done); while forget_done is false
    /// (a failed save) it stays, so the next start retries. Returns whether
    /// the marker was removed.
    @discardableResult
    public func consumeForget(forgetDone: Bool) throws -> Bool {
        guard forgetDone, forgetRequested else { return false }
        do {
            try files.remove(forgetMarker)
        } catch {
            throw LochnessError.file("Could not remove the forget-server marker: \(error.localizedDescription)")
        }
        return true
    }

    // MARK: force-reauth

    /// The app's Re-authenticate: the next start rotates the node key once
    /// (force_reauth with the pre-auth key the app just stored). The marker
    /// holds a fresh token, so only a start that read this very marker can
    /// remove it (an older start that sent force_reauth cannot remove a
    /// newer request). Returns the token.
    @discardableResult
    public func requestReauth(token: String = UUID().uuidString) throws -> String {
        do {
            try files.write(Data(token.utf8), to: reauthMarker)
        } catch {
            throw LochnessError.file("Could not save the Re-authenticate request: \(error.localizedDescription)")
        }
        return token
    }

    public var reauthRequested: Bool { files.exists(reauthMarker) }

    /// The marker's token, nil with no marker; an unreadable marker reads
    /// as "" (still a request, removable by the start that read "").
    public func reauthToken() -> String? {
        guard reauthRequested else { return nil }
        do {
            return String(decoding: try files.read(reauthMarker), as: UTF8.self)
        } catch {
            return ""
        }
    }

    /// Removes the force-reauth marker if it still holds token (TunnelStarter,
    /// once the start that read it saw its outcome). Returns whether it was
    /// removed; a different token (a newer request) is left alone.
    @discardableResult
    public func consumeReauth(token: String) throws -> Bool {
        guard reauthToken() == token else { return false }
        do {
            try files.remove(reauthMarker)
        } catch {
            throw LochnessError.file("Could not remove the force-reauth marker: \(error.localizedDescription)")
        }
        return true
    }

    // MARK: last-status.json

    /// {"v":1,"error":"<text>","status":<lc_status JSON or null>}.
    public struct LastStatus: Equatable {
        public var error: String
        public var status: NodeStatus?
    }

    public func writeLastStatus(error: String, statusJSON: Data?) throws {
        var obj: [String: Any] = ["v": 1, "error": error, "status": NSNull()]
        if let statusJSON {
            obj["status"] = try JSONSerialization.jsonObject(with: statusJSON)
        }
        let data = try JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
        do {
            try files.write(data, to: lastStatus)
        } catch {
            throw LochnessError.file("Could not write \(ContainerFiles.lastStatusName): \(error.localizedDescription)")
        }
    }

    /// The last failed start, or nil when there is none.
    public func readLastStatus() throws -> LastStatus? {
        guard files.exists(lastStatus) else { return nil }
        let obj = try files.read(lastStatus).jsonObject(ContainerFiles.lastStatusName)
        guard let error = obj["error"] as? String else {
            throw LochnessError.malformed("\(ContainerFiles.lastStatusName): no error text")
        }
        var status: NodeStatus?
        if let s = obj["status"], !(s is NSNull) {
            status = try NodeStatus.decode(try JSONSerialization.data(withJSONObject: s))
        }
        return LastStatus(error: error, status: status)
    }

    public func removeLastStatus() throws {
        do {
            try files.remove(lastStatus)
        } catch {
            throw LochnessError.file("Could not remove \(ContainerFiles.lastStatusName): \(error.localizedDescription)")
        }
    }
}

extension StatusModel {
    /// The warning line for a failed start read back from last-status.json:
    /// the status's own texts (as when connected), else the error text.
    public static func warning(for last: ContainerFiles.LastStatus) -> String {
        if let s = last.status, let w = warning(for: s) { return w }
        return last.error
    }
}
