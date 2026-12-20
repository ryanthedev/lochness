import Foundation

/// The app's messages to the extension (sendProviderMessage ->
/// handleAppMessage): {"op":"status"}, answered with the lc_status JSON;
/// {"op":"resolve","name":...}, answered with lc_resolve's JSON;
/// {"op":"ping","target":...}, answered with lc_ping's JSON; and
/// {"op":"set_prefs","exit_node":...,"accept_routes":...}, answered with
/// {"ok":true,"v":1}; or {"v":1,"error":"..."} when there is no answer.
public enum AppMessage: Equatable {
    case status
    case resolve(String)
    /// One disco ping of a peer (its name, MagicDNS name or overlay
    /// address): the extension answers off its serial queue, since
    /// lc_ping waits up to pingTimeoutMS for the pong.
    case ping(String)
    case setPrefs(exitNode: String, acceptRoutes: Bool)

    public var data: Data {
        switch self {
        case .status: return Data(#"{"op":"status"}"#.utf8)
        case .resolve(let name):
            return (try? JSONSerialization.data(withJSONObject: ["op": "resolve", "name": name], options: [.sortedKeys])) ?? Data()
        case .ping(let target):
            return (try? JSONSerialization.data(withJSONObject: ["op": "ping", "target": target], options: [.sortedKeys])) ?? Data()
        case .setPrefs(let exitNode, let acceptRoutes):
            return (try? JSONSerialization.data(withJSONObject: [
                "op": "set_prefs",
                "exit_node": exitNode,
                "accept_routes": acceptRoutes,
            ], options: [.sortedKeys])) ?? Data()
        }
    }

    public static func decode(_ data: Data) throws -> AppMessage {
        let obj = try data.jsonObject("app message")
        switch obj["op"] as? String {
        case "status"?: return .status
        case "resolve"?:
            guard let name = obj["name"] as? String else { throw LochnessError.malformed("app message: resolve without a name") }
            return .resolve(name)
        case "ping"?:
            guard let target = obj["target"] as? String else { throw LochnessError.malformed("app message: ping without a target") }
            return .ping(target)
        case "set_prefs"?:
            guard let exitNode = obj["exit_node"] as? String,
                  let acceptRoutes = obj["accept_routes"] as? Bool else {
                throw LochnessError.malformed("app message: set_prefs needs exit_node and accept_routes")
            }
            return .setPrefs(exitNode: exitNode, acceptRoutes: acceptRoutes)
        case let op?: throw LochnessError.malformed("app message: unknown op \(op.debugDescription)")
        case nil: throw LochnessError.malformed("app message: no op")
        }
    }

    /// The wait the extension gives lc_ping for a pong.
    public static let pingTimeoutMS: Int64 = 5000

    /// The extension's answer to an app message; status returns lc_status's
    /// JSON, or nil when no tunnel is running; resolve lc_resolve's JSON,
    /// or nil the same way (or for a refused name); ping lc_ping's JSON, or
    /// nil the same way (or for a refused target); setPrefs returns
    /// lc_update_prefs's return code (0 = ok), or nil when no tunnel is running.
    public static func reply(to data: Data, status: () -> Data?, resolve: (String) -> Data? = { _ in nil },
                             ping: (String) -> Data? = { _ in nil },
                             setPrefs: (String, Bool) -> Int32? = { _, _ in nil }) -> Data {
        do {
            switch try decode(data) {
            case .status:
                return status() ?? errorReply("no tunnel is running")
            case .resolve(let name):
                let n = name.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !n.isEmpty else { return errorReply("type a name to resolve") }
                return resolve(n) ?? errorReply("no answer: no tunnel is running, or the name is over 253 bytes")
            case .ping(let target):
                let t = target.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !t.isEmpty else { return errorReply("pick a peer to ping") }
                return ping(t) ?? errorReply("no answer: no tunnel is running, or the target is over 253 bytes")
            case .setPrefs(let exitNode, let acceptRoutes):
                let exit = exitNode.trimmingCharacters(in: .whitespacesAndNewlines)
                guard exit.utf8.count <= ProviderConfig.maxExitNodeBytes,
                      !exit.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
                    return errorReply("Exit node must be at most \(ProviderConfig.maxExitNodeBytes) bytes with no control characters")
                }
                guard let rc = setPrefs(exit, acceptRoutes) else { return errorReply("no tunnel is running") }
                guard rc == 0 else { return errorReply("update prefs failed: \(LCCode.text(rc))") }
                return Data(#"{"ok":true,"v":1}"#.utf8)
            }
        } catch {
            return errorReply(error.localizedDescription)
        }
    }

    static func errorReply(_ text: String) -> Data {
        (try? JSONSerialization.data(withJSONObject: ["v": 1, "error": text], options: [.sortedKeys])) ?? Data()
    }

    /// What the app makes of a reply.
    public enum Reply: Equatable {
        case status(NodeStatus)
        case error(String)
    }

    public static func decodeReply(_ data: Data) -> Reply {
        if let obj = try? data.jsonObject("reply"), obj["backend_state"] == nil, let e = obj["error"] as? String {
            return .error(e)
        }
        do {
            return .status(try NodeStatus.decode(data))
        } catch {
            return .error(error.localizedDescription)
        }
    }

    /// The resolve field's result line for a resolve reply: "name: addr,
    /// addr", "name: no addresses", or the error.
    public static func resolveText(_ data: Data?) -> String {
        guard let data, let obj = try? data.jsonObject("resolve reply") else { return "no reply from the extension" }
        let name = obj["name"] as? String
        if let e = obj["error"] as? String { return e }
        guard let name, let addrs = obj["addrs"] as? [String] else { return "resolve: malformed reply" }
        return addrs.isEmpty ? "\(name): no addresses" : "\(name): " + addrs.joined(separator: ", ")
    }

    /// lc_ping's JSON (localapi.PingResult with "v"); an errorReply decodes
    /// as one with only error set.
    public struct PingReply: Decodable, Equatable {
        public var peerName: String?
        public var peerIP: String?
        public var kind: String?
        public var addr: String?
        public var region: Int?
        public var latencyMS: Double?
        public var error: String?

        enum CodingKeys: String, CodingKey {
            case peerName = "peer_name", peerIP = "peer_ip", kind, addr, region, latencyMS = "latency_ms", error
        }

        public init(peerName: String? = nil, peerIP: String? = nil, kind: String? = nil, addr: String? = nil,
                    region: Int? = nil, latencyMS: Double? = nil, error: String? = nil) {
            (self.peerName, self.peerIP, self.kind, self.addr) = (peerName, peerIP, kind, addr)
            (self.region, self.latencyMS, self.error) = (region, latencyMS, error)
        }
    }

    /// A ping reply as the peer row shows it: the pong's path and round
    /// trip, or why there was none.
    public static func pingState(_ data: Data?) -> PeerPingState {
        guard let data else { return .failed("no reply from the extension") }
        guard let r = try? JSONDecoder().decode(PingReply.self, from: data) else { return .failed("ping: malformed reply") }
        if let e = r.error, !e.isEmpty { return .failed(e) }
        guard let kind = r.kind, kind == PathKind.direct || kind == PathKind.derp, let ms = r.latencyMS, ms > 0 else {
            return .failed("ping: malformed reply")
        }
        return .result(kind: kind, latencyMS: ms)
    }

    /// Nil when a set_prefs reply succeeded ({"ok":true,"v":1}), else the error text.
    public static func setPrefsError(_ data: Data?) -> String? {
        guard let data, let obj = try? data.jsonObject("set_prefs reply") else { return "no reply from the extension" }
        if let e = obj["error"] as? String { return e }
        if obj["ok"] as? Bool == true { return nil }
        return "set_prefs: malformed reply"
    }
}
