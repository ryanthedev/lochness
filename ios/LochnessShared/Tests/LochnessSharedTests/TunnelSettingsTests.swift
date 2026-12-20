import NetworkExtension
import XCTest
@testable import LochnessShared

final class TunnelSettingsTests: XCTestCase {
    private func settings(_ s: String, log: LogSink = LogSink()) throws -> NEPacketTunnelNetworkSettings? {
        try TunnelSettings.decode(json(s), log: log.f).networkSettings(log: log.f)
    }

    private func v4Routes(_ rs: [NEIPv4Route]?) -> [String] { (rs ?? []).map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" } }
    private func v6Routes(_ rs: [NEIPv6Route]?) -> [String] { (rs ?? []).map { "\($0.destinationAddress)/\($0.destinationNetworkPrefixLength)" } }

    // DW-6.1: the exact JSON Go's nesettings renders (v4 and v6).
    func test_DW_6_1_V4AndV6() throws {
        let ns = try XCTUnwrap(settings(#"{"v":1,"addresses":["100.64.0.5/32","fd7a:115c:a1e0::5/128"],"included_routes":["100.64.0.0/10","fd7a:115c:a1e0::/48"],"excluded_routes":[],"mtu":1280,"dns":null}"#))
        XCTAssertEqual(ns.tunnelRemoteAddress, "127.0.0.1")
        XCTAssertEqual(ns.mtu, 1280)
        XCTAssertEqual(ns.ipv4Settings?.addresses, ["100.64.0.5"])
        XCTAssertEqual(ns.ipv4Settings?.subnetMasks, ["255.255.255.255"])
        XCTAssertEqual(v4Routes(ns.ipv4Settings?.includedRoutes), ["100.64.0.0/255.192.0.0"])
        XCTAssertEqual(v4Routes(ns.ipv4Settings?.excludedRoutes), [])
        XCTAssertEqual(ns.ipv6Settings?.addresses, ["fd7a:115c:a1e0::5"])
        XCTAssertEqual(ns.ipv6Settings?.networkPrefixLengths, [120], "clamped to /120 as wireguard-apple")
        XCTAssertEqual(v6Routes(ns.ipv6Settings?.includedRoutes), ["fd7a:115c:a1e0::/48"])
        XCTAssertNil(ns.dnsSettings)
    }

    func test_DW_6_1_V4Only() throws {
        let ns = try XCTUnwrap(settings(#"{"v":1,"addresses":["100.64.0.5/32"],"included_routes":["100.64.0.7/32"],"excluded_routes":[],"mtu":1280,"dns":null}"#))
        XCTAssertNotNil(ns.ipv4Settings)
        XCTAssertNil(ns.ipv6Settings)
        XCTAssertEqual(v4Routes(ns.ipv4Settings?.includedRoutes), ["100.64.0.7/255.255.255.255"])
    }

    func testV4OnlyDropsV6Routes() throws {
        let log = LogSink()
        let ns = try XCTUnwrap(settings(#"{"v":1,"addresses":["100.64.0.5/32"],"included_routes":[],"excluded_routes":["fd00::/8"],"mtu":1280,"dns":null}"#, log: log))
        XCTAssertNil(ns.ipv6Settings)
        XCTAssertEqual(log.lines, ["settings: no IPv6 address: IPv6 routes are left out"])
    }

    func test_DW_6_1_V6Only() throws {
        let log = LogSink()
        let ns = try XCTUnwrap(settings(#"{"v":1,"addresses":["fd7a::5/64"],"included_routes":["fd7a::/64","10.0.0.0/8"],"excluded_routes":[],"mtu":1280,"dns":null}"#, log: log))
        XCTAssertNil(ns.ipv4Settings)
        XCTAssertEqual(ns.ipv6Settings?.networkPrefixLengths, [64])
        XCTAssertEqual(v6Routes(ns.ipv6Settings?.includedRoutes), ["fd7a::/64"])
        XCTAssertEqual(log.lines, ["settings: no IPv4 address: IPv4 routes are left out"])
    }

    func test_DW_6_1_RoutesMaskedAndExcluded() throws {
        let ns = try XCTUnwrap(settings(#"{"v":1,"addresses":["10.1.2.3/24","fd00::1/128"],"included_routes":["192.168.7.9/20"],"excluded_routes":["10.1.2.0/28","fd00:1:2::7/32"],"mtu":1280,"dns":null}"#))
        XCTAssertEqual(ns.ipv4Settings?.subnetMasks, ["255.255.255.0"])
        XCTAssertEqual(v4Routes(ns.ipv4Settings?.includedRoutes), ["192.168.0.0/255.255.240.0"])
        XCTAssertEqual(v4Routes(ns.ipv4Settings?.excludedRoutes), ["10.1.2.0/255.255.255.240"])
        XCTAssertEqual(v6Routes(ns.ipv6Settings?.excludedRoutes), ["fd00:1::/32"])
    }

    func test_DW_6_1_MTU() throws {
        XCTAssertEqual(try settings(#"{"v":1,"addresses":["100.64.0.5/32"],"mtu":1420,"dns":null}"#)?.mtu, 1420)
        XCTAssertEqual(try settings(#"{"v":1,"addresses":["100.64.0.5/32"],"mtu":0}"#)?.mtu, 1280, "0 = Go's DefaultMTU")
        XCTAssertEqual(try settings(#"{"v":1,"addresses":["100.64.0.5/32"]}"#)?.mtu, 1280)
        XCTAssertThrowsError(try settings(#"{"v":1,"addresses":["100.64.0.5/32"],"mtu":-1}"#))
    }

    func test_DW_6_1_DNSPresent() throws {
        let ns = try XCTUnwrap(settings(#"{"v":1,"addresses":["100.64.0.5/32"],"included_routes":[],"excluded_routes":[],"mtu":1280,"dns":{"servers":["100.100.100.100"],"match_domains":["tail.example"],"search_domains":["tail.example"]}}"#))
        let d = try XCTUnwrap(ns.dnsSettings)
        XCTAssertEqual(d.servers, ["100.100.100.100"])
        XCTAssertEqual(d.matchDomains, ["tail.example"])
        XCTAssertEqual(d.searchDomains, ["tail.example"])
    }

    func test_DW_6_1_DNSAbsentOrUnusable() throws {
        XCTAssertNil(try settings(#"{"v":1,"addresses":["100.64.0.5/32"],"mtu":1280}"#)?.dnsSettings)
        let log = LogSink()
        let ns = try settings(#"{"v":1,"addresses":["100.64.0.5/32"],"mtu":1280,"dns":{"servers":["100.100.100.100"],"match_domains":[]}}"#, log: log)
        XCTAssertNil(ns?.dnsSettings, "never all DNS (TN3120)")
        XCTAssertEqual(log.lines, ["settings: dns needs servers and match_domains: left out"])
    }

    func test_DW_6_1_UnknownFieldIgnoredWithLog() throws {
        let log = LogSink()
        let ns = try settings(#"{"v":1,"addresses":["100.64.0.5/32"],"included_routes":[],"excluded_routes":[],"mtu":1280,"dns":{"servers":["1.1.1.1"],"match_domains":["x"],"zz":1},"new_field":true,"another":[1]}"#, log: log)
        XCTAssertNotNil(ns?.ipv4Settings)
        XCTAssertEqual(log.lines, ["settings: ignoring unknown field(s) another, new_field", "settings dns: ignoring unknown field(s) zz"])
    }

    func testNoAddressesClearsSettings() throws {
        let log = LogSink()
        XCTAssertNil(try settings(#"{"v":1,"addresses":[],"included_routes":["100.64.0.0/10"],"excluded_routes":[],"mtu":1280,"dns":null}"#, log: log))
        XCTAssertEqual(log.lines, ["settings: no addresses: routes are left out"])
        XCTAssertNil(try settings(#"{"v":1,"addresses":[],"mtu":1280}"#))
    }

    func testMalformed() {
        for (s, want) in [
            ("[]", "settings: not a JSON object"),
            ("nope", nil),
            (#"{"v":2,"addresses":[]}"#, "settings: version 2, want 1"),
            (#"{"v":1}"#, "settings: missing field addresses"),
            (#"{"v":1,"addresses":"x"}"#, nil),
            (#"{"v":1,"addresses":["100.64.0.5"]}"#, #"prefix "100.64.0.5" is not address/bits"#),
            (#"{"v":1,"addresses":["100.64.0.5/33"]}"#, #"prefix "100.64.0.5/33": bits outside 0...32"#),
            (#"{"v":1,"addresses":["fd00::1/129"]}"#, #"prefix "fd00::1/129": bits outside 0...128"#),
            (#"{"v":1,"addresses":["host/32"]}"#, #"prefix "host/32": not an IP address"#),
            (#"{"v":1,"addresses":[],"included_routes":["1.2.3.4/x"]}"#, #"prefix "1.2.3.4/x" is not address/bits"#),
        ] {
            XCTAssertThrowsError(try TunnelSettings.decode(json(s), log: { _ in }), s) { err in
                if let want { XCTAssertEqual(err.localizedDescription, want, s) }
            }
        }
    }

    func testPrefixCanonical() throws {
        let p = try IPPrefix("FD7A:0:0::5/128")
        XCTAssertEqual(p.address, "fd7a::5")
        XCTAssertEqual(p.description, "fd7a::5/128")
        XCTAssertEqual(try IPPrefix("0.0.0.0/0").subnetMask, "0.0.0.0")
        XCTAssertEqual(try IPPrefix("10.9.8.7/0").network, "0.0.0.0")
        XCTAssertEqual(try IPPrefix("::1/0").network, "::")
    }
}
