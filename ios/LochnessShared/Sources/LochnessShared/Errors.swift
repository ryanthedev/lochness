import Foundation
import Security

/// The errors of LochnessShared; each carries its readable cause.
public enum LochnessError: Error, Equatable, LocalizedError {
    /// A JSON document or field that does not have the expected shape.
    case malformed(String)
    /// A value the user typed that cannot be used.
    case invalidInput(String)
    /// A Keychain call that failed with an OSStatus.
    case keychain(String, OSStatus)
    /// A file operation in the App Group container that failed.
    case file(String)
    /// A tunnel start that failed (the text is shown to the user).
    case start(String)

    public var errorDescription: String? {
        switch self {
        case .malformed(let s), .invalidInput(let s), .file(let s), .start(let s): return s
        case .keychain(let s, let status):
            return "\(s) (OSStatus \(status))" + (LochnessError.keychainHints[status].map { ": " + $0 } ?? "")
        }
    }

    /// What the Keychain failures seen at device bring-up mean (docs/ios.md).
    static let keychainHints: [OSStatus: String] = [
        errSecMissingEntitlement: "this target is not entitled to the App Group used as the Keychain access group; check APP_GROUP_ID in Developer.xcconfig and that both App IDs have that App Group",
    ]
}

/// A log line sink; the extension points it at os.Logger.
public typealias LogFunc = (String) -> Void

extension Data {
    /// A JSON object, or a malformed error naming what was being read.
    func jsonObject(_ what: String) throws -> [String: Any] {
        let any: Any
        do {
            any = try JSONSerialization.jsonObject(with: self)
        } catch {
            throw LochnessError.malformed("\(what): not JSON: \(error.localizedDescription)")
        }
        guard let obj = any as? [String: Any] else { throw LochnessError.malformed("\(what): not a JSON object") }
        return obj
    }
}

/// Logs the keys of obj that are not in known (a newer Go may add fields).
func logUnknownFields(_ obj: [String: Any], known: Set<String>, what: String, log: LogFunc) {
    let unknown = Set(obj.keys).subtracting(known).sorted()
    if !unknown.isEmpty {
        log("\(what): ignoring unknown field(s) \(unknown.joined(separator: ", "))")
    }
}

/// Decodes data as T, mapping a decoding error to a readable malformed error.
func decodeJSON<T: Decodable>(_ type: T.Type, from data: Data, what: String) throws -> T {
    do {
        return try JSONDecoder().decode(type, from: data)
    } catch let DecodingError.keyNotFound(key, _) {
        throw LochnessError.malformed("\(what): missing field \(key.stringValue)")
    } catch let DecodingError.typeMismatch(_, ctx), let DecodingError.valueNotFound(_, ctx) {
        let path = ctx.codingPath.map(\.stringValue).joined(separator: ".")
        throw LochnessError.malformed("\(what): field \(path): \(ctx.debugDescription)")
    } catch {
        throw LochnessError.malformed("\(what): \(error.localizedDescription)")
    }
}
