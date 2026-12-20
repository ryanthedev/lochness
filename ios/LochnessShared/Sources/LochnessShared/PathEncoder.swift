import Foundation

/// The path JSON lc_link_changed takes (pathmon, strict: exactly these
/// four fields): {"v":1,"status":"satisfied"|"unsatisfied"|
/// "requiresConnection","interface":"en0","expensive":false}.
public struct PathSnapshot: Equatable, Codable {
    public enum Status: String, Codable {
        case satisfied, unsatisfied, requiresConnection
    }

    public var status: Status
    /// The default interface's name ("" when there is none).
    public var interface: String
    public var expensive: Bool

    public init(status: Status, interface: String, expensive: Bool) {
        (self.status, self.interface, self.expensive) = (status, interface, expensive)
    }
}

public enum PathEncoder {
    private struct Wire: Codable {
        var v: Int
        var status: PathSnapshot.Status
        var interface: String
        var expensive: Bool
    }

    public static func encode(_ p: PathSnapshot) -> Data {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        // Strings, a bool and an int always encode.
        return (try? enc.encode(Wire(v: 1, status: p.status, interface: p.interface, expensive: p.expensive))) ?? Data()
    }

    public static func decode(_ data: Data) throws -> PathSnapshot {
        let w = try decodeJSON(Wire.self, from: data, what: "path")
        guard w.v == 1 else { throw LochnessError.malformed("path: version \(w.v), want 1") }
        return PathSnapshot(status: w.status, interface: w.interface, expensive: w.expensive)
    }
}
