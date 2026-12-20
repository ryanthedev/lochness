import Foundation
import NetworkExtension

/// The settings JSON Go's nesettings sends with apply_settings:
/// {"v":1,"addresses":[...],"included_routes":[...],"excluded_routes":[],
///  "mtu":1280,"dns":null}; dns (plan 4 phase 9) is null with MagicDNS off,
/// else {"servers":[<ServiceAddr>],"match_domains":[<suffix>],
/// "search_domains":[<suffix>],"global":false}, or, while an exit node is
/// chosen, "match_domains":[""] (every name) with "global":true.
/// Unknown fields are logged and ignored, so Go can add fields.
public struct TunnelSettings: Equatable {
    public struct DNS: Equatable {
        public var servers: [String]
        public var matchDomains: [String]
        public var searchDomains: [String]
        /// An exit node is chosen: every name goes to the servers.
        public var global = false
    }

    public var addresses: [IPPrefix]
    public var includedRoutes: [IPPrefix]
    public var excludedRoutes: [IPPrefix]
    public var mtu: Int
    public var dns: DNS?

    /// The MTU of an "mtu" of 0 (Go's DefaultMTU).
    public static let defaultMTU = 1280

    /// iOS ignores IPv6 address prefixes longer than /120 (wireguard-apple
    /// PacketTunnelSettingsGenerator.swift), so addresses are clamped to it.
    public static let maxIPv6AddressBits = 120

    private static let fields: Set<String> = ["v", "addresses", "included_routes", "excluded_routes", "mtu", "dns"]
    private static let dnsFields: Set<String> = ["servers", "match_domains", "search_domains", "global"]

    private struct Wire: Decodable {
        struct DNS: Decodable {
            var servers: [String]?
            var match_domains: [String]?
            var search_domains: [String]?
            var global: Bool?
        }
        var v: Int
        var addresses: [String]
        var included_routes: [String]?
        var excluded_routes: [String]?
        var mtu: Int?
        var dns: DNS?
    }

    public static func decode(_ data: Data, log: LogFunc) throws -> TunnelSettings {
        let obj = try data.jsonObject("settings")
        logUnknownFields(obj, known: fields, what: "settings", log: log)
        if let dns = obj["dns"] as? [String: Any] {
            logUnknownFields(dns, known: dnsFields, what: "settings dns", log: log)
        }
        let w = try decodeJSON(Wire.self, from: data, what: "settings")
        guard w.v == 1 else { throw LochnessError.malformed("settings: version \(w.v), want 1") }
        let mtu = w.mtu ?? 0
        guard mtu >= 0 else { throw LochnessError.malformed("settings: mtu \(mtu) is negative") }
        let s = TunnelSettings(
            addresses: try w.addresses.map(IPPrefix.init),
            includedRoutes: try (w.included_routes ?? []).map(IPPrefix.init),
            excludedRoutes: try (w.excluded_routes ?? []).map(IPPrefix.init),
            mtu: mtu == 0 ? defaultMTU : mtu,
            dns: w.dns.map { DNS(servers: $0.servers ?? [], matchDomains: $0.match_domains ?? [], searchDomains: $0.search_domains ?? [],
                                 global: $0.global ?? false) })
        try s.checkAllNames()
        return s
    }

    /// The default routes: present in included_routes while an exit node
    /// is chosen.
    static let defaultRoutes = ["0.0.0.0/0", "::/0"]

    /// Whether included_routes hold both default routes.
    public var routesEverything: Bool {
        let have = Set(includedRoutes.map(\.description))
        return TunnelSettings.defaultRoutes.allSatisfy(have.contains)
    }

    /// The guard on all-names DNS: an empty match domain (every name to the
    /// tunnel's resolver) only with "global": true and both default routes,
    /// i.e. while an exit node takes all traffic anyway (the one exception
    /// to TN3120's "never claim all DNS"). Anything else is refused: the
    /// apply fails and the settings in force stay (fail closed).
    /// Both families need an address too: networkSettings leaves out the
    /// routes of a family without one, so ::/0 would be dropped and that
    /// family's traffic would leave the phone directly (lochness-server
    /// always assigns both).
    func checkAllNames() throws {
        guard let dns else { return }
        // Without servers networkSettings would leave DNS out, so all-names
        // DNS would fall back to the phone's own resolvers (Go always sends one).
        guard !dns.servers.isEmpty else {
            throw LochnessError.malformed("settings: a dns object needs at least one server")
        }
        guard dns.matchDomains.contains("") else { return }
        guard dns.global, routesEverything else {
            throw LochnessError.malformed(#"settings: dns match_domains [""] (every name) needs "global": true and both default routes"#)
        }
        guard addresses.contains(where: \.isIPv4), addresses.contains(where: { !$0.isIPv4 }) else {
            throw LochnessError.malformed("settings: an exit node needs an IPv4 and an IPv6 address (a family without one would bypass the tunnel)")
        }
    }

    /// The settings for setTunnelNetworkSettings; nil (clear the settings)
    /// when there are no addresses, which Go sends after a change to an
    /// empty config. Routes of a family without an address, and DNS without
    /// servers or match domains, cannot be applied: they are left out and
    /// logged. DNS for every name (match domain "") reaches here only as
    /// decode's guard allows it: with an exit node chosen.
    public func networkSettings(log: LogFunc) -> NEPacketTunnelNetworkSettings? {
        if addresses.isEmpty {
            if !includedRoutes.isEmpty || !excludedRoutes.isEmpty { log("settings: no addresses: routes are left out") }
            return nil
        }
        let ns = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        ns.mtu = NSNumber(value: mtu)

        let v4 = addresses.filter(\.isIPv4), v6 = addresses.filter { !$0.isIPv4 }
        let (in4, in6) = TunnelSettings.split(includedRoutes)
        let (ex4, ex6) = TunnelSettings.split(excludedRoutes)
        if !v4.isEmpty {
            let s = NEIPv4Settings(addresses: v4.map(\.address), subnetMasks: v4.map(\.subnetMask))
            s.includedRoutes = in4.map { NEIPv4Route(destinationAddress: $0.network, subnetMask: $0.subnetMask) }
            s.excludedRoutes = ex4.map { NEIPv4Route(destinationAddress: $0.network, subnetMask: $0.subnetMask) }
            ns.ipv4Settings = s
        } else if !in4.isEmpty || !ex4.isEmpty {
            log("settings: no IPv4 address: IPv4 routes are left out")
        }
        if !v6.isEmpty {
            let s = NEIPv6Settings(addresses: v6.map(\.address),
                                   networkPrefixLengths: v6.map { NSNumber(value: min($0.bits, TunnelSettings.maxIPv6AddressBits)) })
            s.includedRoutes = in6.map { NEIPv6Route(destinationAddress: $0.network, networkPrefixLength: NSNumber(value: $0.bits)) }
            s.excludedRoutes = ex6.map { NEIPv6Route(destinationAddress: $0.network, networkPrefixLength: NSNumber(value: $0.bits)) }
            ns.ipv6Settings = s
        } else if !in6.isEmpty || !ex6.isEmpty {
            log("settings: no IPv6 address: IPv6 routes are left out")
        }
        if let dns {
            if dns.servers.isEmpty || dns.matchDomains.isEmpty {
                log("settings: dns needs servers and match_domains: left out")
            } else {
                let d = NEDNSSettings(servers: dns.servers)
                d.matchDomains = dns.matchDomains
                d.searchDomains = dns.searchDomains.isEmpty ? nil : dns.searchDomains
                ns.dnsSettings = d
            }
        }
        return ns
    }

    private static func split(_ ps: [IPPrefix]) -> ([IPPrefix], [IPPrefix]) {
        (ps.filter(\.isIPv4), ps.filter { !$0.isIPv4 })
    }
}
