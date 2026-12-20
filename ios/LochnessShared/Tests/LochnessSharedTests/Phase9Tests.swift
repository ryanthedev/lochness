import Foundation
import NetworkExtension
import XCTest
@testable import LochnessShared

/// Plan 4 Phase 9: MagicDNS settings, the exit-node picker, accepted
/// routes, the resolve field and the status warnings.
final class Phase9Tests: XCTestCase {
    private func decode(_ s: String, log: LogSink = LogSink()) throws -> TunnelSettings {
        try TunnelSettings.decode(json(s), log: log.f)
    }

    private static let exitRoutes = #""included_routes":["0.0.0.0/0","10.1.0.0/16","100.64.0.0/10","100.127.255.254/32","::/0","fd7a:115c:a1e0::/48"]"#
    private static let addrs = #""addresses":["100.64.0.5/32","fd7a:115c:a1e0::5/128"]"#

    private static func settingsJSON(routes: String = exitRoutes, dns: String) -> String {
        #"{"v":1,\#(addrs),\#(routes),"excluded_routes":[],"mtu":1280,"dns":\#(dns)}"#
    }

    // DW-9.1: the dns object Go renders for a split (non-exit) config:
    // NEDNSSettings with the server's ServiceAddr, the suffix as match and
    // search domain; global false.
    func test_DW_9_1_SplitDNSFromServiceAddr() throws {
        for svc in ["100.127.255.254", "10.213.255.254"] {
            let s = try decode(Phase9Tests.settingsJSON(routes: #""included_routes":["100.64.0.0/10"]"#,
                dns: #"{"servers":["\#(svc)"],"match_domains":["lochness.internal"],"search_domains":["lochness.internal"],"global":false}"#))
            XCTAssertEqual(s.dns, TunnelSettings.DNS(servers: [svc], matchDomains: ["lochness.internal"], searchDomains: ["lochness.internal"], global: false))
            let d = try XCTUnwrap(s.networkSettings(log: { _ in })?.dnsSettings)
            XCTAssertEqual(d.servers, [svc])
            XCTAssertEqual(d.matchDomains, ["lochness.internal"])
            XCTAssertEqual(d.searchDomains, ["lochness.internal"])
        }
    }

    // DW-9.1: all-names DNS ([""]) is applied with global true and both
    // default routes (an exit node chosen), with the default routes in
    // the IPv4 and IPv6 settings.
    func test_DW_9_1_GlobalDNSWithDefaultRoutes() throws {
        let s = try decode(Phase9Tests.settingsJSON(
            dns: #"{"servers":["100.127.255.254"],"match_domains":[""],"search_domains":["lochness.internal"],"global":true}"#))
        XCTAssertTrue(s.dns?.global ?? false)
        XCTAssertTrue(s.routesEverything)
        let ns = try XCTUnwrap(s.networkSettings(log: { _ in }))
        XCTAssertEqual(ns.dnsSettings?.matchDomains, [""])
        XCTAssertEqual(ns.dnsSettings?.servers, ["100.127.255.254"])
        XCTAssertTrue((ns.ipv4Settings?.includedRoutes ?? []).contains { $0.destinationAddress == "0.0.0.0" && $0.destinationSubnetMask == "0.0.0.0" })
        XCTAssertTrue((ns.ipv6Settings?.includedRoutes ?? []).contains { $0.destinationAddress == "::" && $0.destinationNetworkPrefixLength == 0 })
    }

    // DW-9.1: the guard refuses [""] with global false, global missing, or
    // without both default routes: the apply fails (the settings in force
    // stay).
    func test_DW_9_1_GuardRefusesAllNamesOutsideExitNodeCase() {
        let allNames = #"{"servers":["100.127.255.254"],"match_domains":[""],"search_domains":[]"#
        for (routes, dnsTail) in [
            (Phase9Tests.exitRoutes, #","global":false}"#),
            (Phase9Tests.exitRoutes, "}"),
            (#""included_routes":["0.0.0.0/0","100.64.0.0/10"]"#, #","global":true}"#),
            (#""included_routes":["::/0"]"#, #","global":true}"#),
            (#""included_routes":[]"#, #","global":true}"#),
        ] {
            let js = Phase9Tests.settingsJSON(routes: routes, dns: allNames + dnsTail)
            XCTAssertThrowsError(try decode(js), js) {
                XCTAssertEqual($0.localizedDescription, #"settings: dns match_domains [""] (every name) needs "global": true and both default routes"#)
            }
        }
        // An exit node with only one address family: the other family's
        // default route could not be applied, so it is refused.
        for a in [#""addresses":["100.64.0.5/32"]"#, #""addresses":["fd7a:115c:a1e0::5/128"]"#] {
            let js = #"{"v":1,\#(a),\#(Phase9Tests.exitRoutes),"excluded_routes":[],"mtu":1280,"dns":{"servers":["100.127.255.254"],"match_domains":[""],"search_domains":[],"global":true}}"#
            XCTAssertThrowsError(try decode(js), js) {
                XCTAssertEqual($0.localizedDescription, "settings: an exit node needs an IPv4 and an IPv6 address (a family without one would bypass the tunnel)")
            }
        }
        // Finding E: a dns object with no servers is refused (networkSettings
        // would drop it, and every name would go to the phone's resolvers).
        for dns in [#"{"servers":[],"match_domains":[""],"search_domains":[],"global":true}"#, #"{"match_domains":["lochness.internal"]}"#] {
            let js = Phase9Tests.settingsJSON(routes: Phase9Tests.exitRoutes, dns: dns)
            XCTAssertThrowsError(try decode(js), js) {
                XCTAssertEqual($0.localizedDescription, "settings: a dns object needs at least one server")
            }
        }
        // Mixed with a real domain is still every name: refused too.
        XCTAssertThrowsError(try decode(Phase9Tests.settingsJSON(routes: #""included_routes":[]"#,
            dns: #"{"servers":["1.2.3.4"],"match_domains":["lochness.internal",""],"search_domains":[],"global":false}"#)))
    }

    // DW-9.1: global is decoded (absent = false) and is no longer an
    // unknown field.
    func test_DW_9_1_GlobalFieldKnown() throws {
        let log = LogSink()
        let s = try decode(Phase9Tests.settingsJSON(routes: #""included_routes":[]"#,
            dns: #"{"servers":["100.127.255.254"],"match_domains":["x"],"search_domains":["x"]}"#), log: log)
        XCTAssertEqual(s.dns?.global, false)
        XCTAssertEqual(log.lines, [])
    }

    // DW-9.1: no Swift source outside tests names real Tailscale's MagicDNS
    // address (the address comes from the netmap's DNSConfig).
    func test_DW_9_1_NoFixedServiceAddrInSwift() throws {
        let ios = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let fixed = ["100", "100", "100", "100"].joined(separator: ".")
        var checked = 0
        for dir in ["App", "Tunnel", "LochnessShared/Sources"] {
            let e = try XCTUnwrap(FileManager.default.enumerator(at: ios.appendingPathComponent(dir), includingPropertiesForKeys: nil), dir)
            for case let f as URL in e where f.pathExtension == "swift" {
                checked += 1
                XCTAssertFalse(try String(contentsOf: f, encoding: .utf8).contains(fixed), f.path)
            }
        }
        XCTAssertGreaterThan(checked, 20, "only \(checked) Swift sources read under \(ios.path)")
    }

    // DW-9.3: the exit-node picker model: None, the peers offering an exit
    // node (sorted, offline marked), and a saved choice not offered now.
    func test_DW_9_3_ExitNodePicker() throws {
        let s = try NodeStatus.decode(json(#"{"backend_state":"Running","peers":[{"id":3,"name":"zeta","online":true,"routes":["0.0.0.0/0","::/0"]},{"id":1,"name":"router","online":true,"routes":["10.1.0.0/16"]},{"id":2,"name":"alpha","routes":["0.0.0.0/0","::/0"]},{"id":5,"name":"half","online":true,"routes":["::/0"]},{"id":4,"name":"plain"}]}"#))
        XCTAssertEqual(ExitNodePicker.choices(status: s, selected: "").map(\.label), ["None", "alpha (offline)", "zeta"],
                       "an exit offer is both default routes (netaddr.HasExitOffer): half offers one")
        XCTAssertEqual(ExitNodePicker.choices(status: s, selected: "zeta").map(\.value), ["", "alpha", "zeta"])
        XCTAssertEqual(ExitNodePicker.choices(status: s, selected: "gone").last,
                       ExitNodePicker.Choice(value: "gone", label: "gone (not offering an exit node now)"))
        XCTAssertEqual(ExitNodePicker.choices(status: nil, selected: ""), [ExitNodePicker.none])
        var screen = StatusScreen()
        screen.vpnChanged(isOn: true)
        screen.reply(.status(s), asked: screen.epoch)
        XCTAssertEqual(screen.exitChoices(selected: "").count, 3)
        // Finding F: a peer with no name is not listed (its value would be
        // None's ""), and a repeated name is listed once (one picker tag each).
        let dup = try NodeStatus.decode(json(#"{"backend_state":"Running","peers":[{"id":1,"name":"","online":true,"routes":["0.0.0.0/0","::/0"]},{"id":2,"name":"e","online":true,"routes":["0.0.0.0/0","::/0"]},{"id":3,"name":"e","routes":["0.0.0.0/0","::/0"]}]}"#))
        let values = ExitNodePicker.choices(status: dup, selected: "").map(\.value)
        XCTAssertEqual(values, ["", "e"])
        XCTAssertEqual(Set(values).count, values.count)
        screen.vpnChanged(isOn: false)
        _ = screen.disconnected(last: nil)
        XCTAssertEqual(screen.exitChoices(selected: "zeta").map(\.value), ["", "zeta"], "disconnected: the saved choice stays")
    }

    // DW-9.3: exit_node, accept_routes and tls_ca are saved, read back and
    // always sent in lc_start's config (exit_node "" = none, so a
    // deselected exit node is never kept by Go's stored choice).
    func test_DW_9_3_ConfigFields() throws {
        let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
        var f = ConnectForm(serverURL: "https://h:1", hostname: "phone")
        f.exitNode = " zeta "
        f.acceptRoutes = true
        f.tlsCA = pem
        let c = try f.config()
        XCTAssertEqual(c.exitNode, "zeta")
        XCTAssertEqual(c.tlsCA, pem + "\n")
        XCTAssertEqual(try ProviderConfig(dictionary: c.dictionary), c)
        XCTAssertEqual(ConnectForm(c).exitNode, "zeta")
        XCTAssertTrue(ConnectForm(c).acceptRoutes)
        let o = try XCTUnwrap(JSONSerialization.jsonObject(with: StartConfig.json(c, authKey: nil, stateDir: "/g", forgetServer: false)) as? [String: Any])
        XCTAssertEqual(o["exit_node"] as? String, "zeta")
        XCTAssertEqual(o["accept_routes"] as? Bool, true)
        XCTAssertEqual(o["tls_ca"] as? String, pem + "\n")

        let plain = try ProviderConfig(serverURL: "http://h:1", serverKey: nil, hostname: "phone")
        XCTAssertEqual(String(decoding: try StartConfig.json(plain, authKey: nil, stateDir: "/g", forgetServer: false), as: UTF8.self),
                       #"{"accept_routes":false,"exit_node":"","hostname":"phone","server_url":"http:\/\/h:1","state_dir":"\/g","v":1}"#)
        XCTAssertEqual(try ProviderConfig(serverURL: "http://h", serverKey: nil, hostname: "", tlsCA: " system ").tlsCA, "system")
        XCTAssertNil(try ProviderConfig(serverURL: "http://h", serverKey: nil, hostname: "", tlsCA: "  ").tlsCA)
        XCTAssertThrowsError(try ProviderConfig(serverURL: "http://h", serverKey: nil, hostname: "", tlsCA: "not a cert"))
        XCTAssertThrowsError(try ProviderConfig(serverURL: "http://h", serverKey: nil, hostname: "", exitNode: String(repeating: "a", count: 256)))
        XCTAssertThrowsError(try ProviderConfig(dictionary: ["server_url": "http://h", "accept_routes": "yes"]))
        // A configuration saved before phase 9 reads as none and off.
        let old = try ProviderConfig(dictionary: ["server_url": "http://h", "hostname": "p"])
        XCTAssertEqual(old.exitNode, "")
        XCTAssertFalse(old.acceptRoutes)
        XCTAssertNil(old.tlsCA)
    }

    // The resolve message: encoded with its name, answered through the
    // resolve closure (trimmed), refused when empty or unanswered; the
    // result line.
    func testResolveMessage() throws {
        let msg = AppMessage.resolve("peer").data
        XCTAssertEqual(String(decoding: msg, as: UTF8.self), #"{"name":"peer","op":"resolve"}"#)
        XCTAssertEqual(try AppMessage.decode(msg), .resolve("peer"))
        var asked: String?
        let reply = AppMessage.reply(to: AppMessage.resolve(" peer ").data, status: { nil }) { name in
            asked = name
            return json(#"{"v":1,"name":"peer.lochness.internal","addrs":["100.64.0.9","fd7a::9"]}"#)
        }
        XCTAssertEqual(asked, "peer")
        XCTAssertEqual(AppMessage.resolveText(reply), "peer.lochness.internal: 100.64.0.9, fd7a::9")
        XCTAssertEqual(AppMessage.resolveText(json(#"{"v":1,"name":"lochness.internal","addrs":[]}"#)), "lochness.internal: no addresses")
        XCTAssertEqual(AppMessage.resolveText(json(#"{"v":1,"error":"dns: not a tailnet name"}"#)), "dns: not a tailnet name")
        XCTAssertEqual(AppMessage.resolveText(AppMessage.reply(to: AppMessage.resolve("  ").data, status: { nil })), "type a name to resolve")
        XCTAssertEqual(AppMessage.resolveText(AppMessage.reply(to: AppMessage.resolve("x").data, status: { nil })),
                       "no answer: no tunnel is running, or the name is over 253 bytes")
        XCTAssertEqual(AppMessage.resolveText(nil), "no reply from the extension")
        XCTAssertEqual(AppMessage.resolveText(json(#"{"v":1}"#)), "resolve: malformed reply")
        XCTAssertEqual(AppMessage.decodeReply(AppMessage.reply(to: json(#"{"op":"resolve"}"#), status: { nil })),
                       .error("app message: resolve without a name"))
    }

    // DW-9.7 (lead, plan 3 task 88 part 3): the warning line shows the
    // node's status warnings (LAN cover, routes not served, the exit node
    // missing, an expired key) and why a chosen exit node is not used,
    // with nothing secret in it.
    func test_DW_9_7_StatusWarningsShown() throws {
        let lan = "accepted routes [192.168.1.0/24] cover this host's LAN 192.168.1.0/24: traffic to it goes through the tailnet"
        let notServing = "the subnet routes [10.1.0.0/16] are not served (the node stays up without them; lochness up retries): iptables: not found"
        let refused = "Exit node zeta refused: MagicDNS is off on the server; an exit node needs it to carry DNS. Internet is blocked until you pick another exit node or turn it off."
        let exitLost = "the exit node zeta is not in the netmap: internet traffic is dropped and names outside the tailnet get SERVFAIL until it is back"
        let js = #"{"v":1,"backend_state":"Running","warning":"node key expired; run lochness up --force-reauth","warnings":["\#(lan)","\#(notServing)","\#(exitLost)"],"bridge":{"handle":1,"exit_node_error":"\#(refused)","no_peer_dropped":4}}"#
        let s = try NodeStatus.decode(json(js))
        XCTAssertEqual(s.bridge?.noPeerDropped, 4)
        let w = try XCTUnwrap(StatusModel.warning(for: s))
        XCTAssertEqual(w.components(separatedBy: "\n"), [
            StatusModel.expiredText, lan, notServing, exitLost,
            refused,  // row 89: Go's whole text, shown as is (a refused pick blocks the internet)
        ])
        var screen = StatusScreen()
        screen.vpnChanged(isOn: true)
        screen.reply(.status(s), asked: screen.epoch)
        XCTAssertEqual(screen.warning, w)
        // No warnings: nothing to say; an empty line is skipped.
        XCTAssertNil(StatusModel.warning(for: try NodeStatus.decode(json(#"{"backend_state":"Running","warnings":[""]}"#))))
    }

    // Task 95: the core's exit warning names the desktop CLI's way out; the
    // app shows its own picker in its place (Go pins the core's text:
    // nebridge TestBL_95a_ExitNodeErrorClearsOnRecovery). Other lines are
    // left as they are.
    func test_BL_95_ExitWarningNamesTheAppAction() throws {
        let core = #"the exit node zeta is not in the netmap or offers no approved exit node: internet traffic is dropped (fail closed) until it is back (lochness up --exit-node "" stops using an exit node)"#
        let js = try JSONSerialization.data(withJSONObject: ["v": 1, "backend_state": "Running", "warnings": [core, "routes"]])
        let w = try XCTUnwrap(StatusModel.warning(for: try NodeStatus.decode(js)))
        XCTAssertEqual(w.components(separatedBy: "\n"), [
            "the exit node zeta is not in the netmap or offers no approved exit node: internet traffic is dropped (fail closed) until it is back (pick another exit node or None under Exit node and routes, then Connect)",
            "routes",
        ])
        XCTAssertFalse(w.contains("lochness up"))
    }

    // DW-9.7: the warning line built from a status never shows the pre-auth
    // key the start config carried (lc_status has no such field; any key
    // that sneaked into an unknown field is not shown either).
    func test_DW_9_7_WarningsCarryNoSecret() throws {
        let key = "lnauth-0123456789abcdef"
        let c = try ProviderConfig(serverURL: "http://h:1", serverKey: nil, hostname: "phone", exitNode: "zeta")
        let start = String(decoding: try StartConfig.json(c, authKey: key, stateDir: "/g", forgetServer: false), as: UTF8.self)
        XCTAssertTrue(start.contains(key))
        let s = try NodeStatus.decode(json(#"{"v":1,"backend_state":"Running","auth_key":"\#(key)","warnings":["the exit node zeta is not in the netmap"],"bridge":{"exit_node_error":"refused"}}"#))
        let w = try XCTUnwrap(StatusModel.warning(for: s))
        XCTAssertFalse(w.contains(key))
        XCTAssertFalse(Diagnostics.line(for: s).contains(key))
    }
}
