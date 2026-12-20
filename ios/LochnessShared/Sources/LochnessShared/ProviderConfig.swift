import Foundation

/// What the app saves in NETunnelProviderProtocol.providerConfiguration and
/// the extension reads at startTunnel: keys server_url, server_key
/// (optional), hostname, exit_node, accept_routes and tls_ca (optional). The server key is a public key, so it may sit
/// in the VPN profile; the pre-auth key never does (it is in the Keychain).
public struct ProviderConfig: Equatable {
    public var serverURL: String
    /// The pinned server key, "mkey:" and 64 lower-case hex digits; nil =
    /// trust on first use.
    public var serverKey: String?
    public var hostname: String
    /// The exit node (a peer's name or overlay address); "" = none.
    public var exitNode = ""
    /// Route the subnet routes peers serve into the tunnel.
    public var acceptRoutes = false
    /// The CA certificates (PEM) an https server must chain to, or
    /// "system" for the system roots; nil = the stored CA or the system
    /// roots (nebridge.Config.TLSCA).
    public var tlsCA: String?

    /// Checks and normalises the fields (see serverKey(fromField:)).
    public init(serverURL: String, serverKey: String?, hostname: String, exitNode: String = "", acceptRoutes: Bool = false,
                tlsCA: String? = nil) throws {
        let url = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let u = URLComponents(string: url), let scheme = u.scheme?.lowercased(),
              scheme == "http" || scheme == "https", let host = u.host, !host.isEmpty else {
            throw LochnessError.invalidInput("Server URL must be http:// or https:// with a host, e.g. http://192.168.1.10:8080")
        }
        self.serverURL = url
        self.serverKey = try ProviderConfig.serverKey(fromField: serverKey ?? "")
        let name = hostname.trimmingCharacters(in: .whitespacesAndNewlines)
        // The server's own limits (wire.checkText): at most 255 bytes, no
        // control characters; empty lets the server name the node.
        guard name.utf8.count <= ProviderConfig.maxHostnameBytes, !name.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
            throw LochnessError.invalidInput("Hostname must be at most \(ProviderConfig.maxHostnameBytes) bytes with no control characters")
        }
        self.hostname = name
        let exit = exitNode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard exit.utf8.count <= ProviderConfig.maxExitNodeBytes, !exit.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
            throw LochnessError.invalidInput("Exit node must be at most \(ProviderConfig.maxExitNodeBytes) bytes with no control characters")
        }
        self.exitNode = exit
        self.acceptRoutes = acceptRoutes
        self.tlsCA = try ProviderConfig.tlsCA(fromField: tlsCA ?? "")
    }

    public static let maxHostnameBytes = 255
    /// nebridge.MaxExitNodeBytes.
    public static let maxExitNodeBytes = 255
    /// A CA bundle larger than this is surely not one.
    public static let maxTLSCABytes = 64 << 10

    /// The TLS CA field: empty = nil; "system" as is; otherwise PEM text
    /// holding a certificate (Go checks it fully at start).
    public static func tlsCA(fromField text: String) throws -> String? {
        let ca = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if ca.isEmpty { return nil }
        if ca == "system" { return ca }
        guard ca.utf8.count <= maxTLSCABytes, ca.contains("-----BEGIN CERTIFICATE-----") else {
            throw LochnessError.invalidInput("TLS CA must be PEM certificates (-----BEGIN CERTIFICATE-----), \"system\", or empty")
        }
        return ca + "\n"
    }

    /// The server key from the screen's text field: empty = nil (trust on
    /// first use); otherwise "mkey:" and 64 hex digits (the text
    /// `lochness-server key` prints), lower-cased. The all-zero key is
    /// refused: Go would read it as no pin.
    public static func serverKey(fromField text: String) throws -> String? {
        let key = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if key.isEmpty { return nil }
        let prefix = "mkey:"
        let digits = key.hasPrefix(prefix) ? key.dropFirst(prefix.count).lowercased() : ""
        guard key.hasPrefix(prefix), digits.count == 64, digits.allSatisfy({ $0.isASCII && $0.isHexDigit }) else {
            throw LochnessError.invalidInput("Server key must be mkey: and 64 hex digits, as lochness-server key prints it")
        }
        guard digits.contains(where: { $0 != "0" }) else {
            throw LochnessError.invalidInput("Server key is all zeros; leave it empty to trust the server on first use")
        }
        return prefix + digits
    }

    /// The providerConfiguration dictionary.
    public var dictionary: [String: Any] {
        var d: [String: Any] = ["server_url": serverURL, "hostname": hostname, "exit_node": exitNode, "accept_routes": acceptRoutes]
        if let serverKey { d["server_key"] = serverKey }
        if let tlsCA { d["tls_ca"] = tlsCA }
        return d
    }

    /// Reads a saved providerConfiguration; nil or a bad value is a
    /// readable error (startTunnel fails with it).
    public init(dictionary d: [String: Any]?) throws {
        guard let d else { throw LochnessError.invalidInput("No lochness configuration: open the app and connect from there") }
        guard let url = d["server_url"] as? String else { throw LochnessError.invalidInput("The saved configuration has no server URL") }
        let key = d["server_key"]
        guard key == nil || key is String else { throw LochnessError.invalidInput("The saved server key is not text") }
        guard d["exit_node"] == nil || d["exit_node"] is String, d["tls_ca"] == nil || d["tls_ca"] is String,
              d["accept_routes"] == nil || d["accept_routes"] is Bool else {
            throw LochnessError.invalidInput("The saved exit node, TLS CA or accept routes setting has the wrong type")
        }
        try self.init(serverURL: url, serverKey: key as? String, hostname: d["hostname"] as? String ?? "",
                      exitNode: d["exit_node"] as? String ?? "", acceptRoutes: d["accept_routes"] as? Bool ?? false,
                      tlsCA: d["tls_ca"] as? String)
    }

    /// Returns a validated copy with only exitNode and acceptRoutes updated
    /// (live config updates preserve serverURL, serverKey, hostname and tlsCA).
    public func updatingPrefs(exitNode: String, acceptRoutes: Bool) throws -> ProviderConfig {
        try ProviderConfig(serverURL: serverURL, serverKey: serverKey, hostname: hostname,
                           exitNode: exitNode, acceptRoutes: acceptRoutes, tlsCA: tlsCA)
    }
}

/// Builds lc_update_prefs's JSON (nebridge.PrefsUpdate, strict: only its
/// known fields).
public enum PrefsUpdate {
    public static func json(exitNode: String, acceptRoutes: Bool) throws -> Data {
        let d: [String: Any] = ["v": 1, "exit_node": exitNode, "accept_routes": acceptRoutes]
        return try JSONSerialization.data(withJSONObject: d, options: [.sortedKeys])
    }
}

/// Builds lc_start's config JSON (nebridge.Config, strict: only its known
/// fields). It carries the pre-auth key: never log it. forceReauth (the
/// force-reauth marker) adds "force_reauth": true, so the node rotates its
/// key with authKey; the hostname is always the saved one (the name the
/// app shows), so a re-auth renames nothing the user did not change.
/// exit_node ("" = none) and accept_routes are always sent: absent, Go
/// would keep the stored choice, so a deselected exit node stayed in use.
public enum StartConfig {
    public static func json(_ c: ProviderConfig, authKey: String?, stateDir: String, forgetServer: Bool,
                            forceReauth: Bool = false) throws -> Data {
        var d: [String: Any] = ["v": 1, "server_url": c.serverURL, "hostname": c.hostname, "state_dir": stateDir,
                                "exit_node": c.exitNode, "accept_routes": c.acceptRoutes]
        if let ca = c.tlsCA { d["tls_ca"] = ca }
        if let authKey, !authKey.isEmpty { d["auth_key"] = authKey }
        if let key = c.serverKey { d["server_key"] = key }
        if forgetServer { d["forget_server"] = true }
        if forceReauth { d["force_reauth"] = true }
        return try JSONSerialization.data(withJSONObject: d, options: [.sortedKeys])
    }
}
