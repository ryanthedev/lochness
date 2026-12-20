import XCTest
@testable import LochnessShared

final class ProviderConfigTests: XCTestCase {
    func test_DW_6_1_RoundTrip() throws {
        let c = try ProviderConfig(serverURL: "http://192.168.1.10:8080", serverKey: nil, hostname: "phone")
        XCTAssertEqual(try ProviderConfig(dictionary: c.dictionary), c)
        XCTAssertEqual(c.dictionary.keys.sorted(), ["accept_routes", "exit_node", "hostname", "server_url"])
    }

    func test_DW_6_5_RoundTripWithServerKey() throws {
        let c = try ProviderConfig(serverURL: "https://lochness.example", serverKey: Golden.pinned, hostname: "")
        XCTAssertEqual(c.dictionary["server_key"] as? String, Golden.pinned)
        XCTAssertEqual(try ProviderConfig(dictionary: c.dictionary), c)
    }

    func test_DW_6_5_ServerKeyField() throws {
        XCTAssertNil(try ProviderConfig.serverKey(fromField: ""))
        XCTAssertNil(try ProviderConfig.serverKey(fromField: "  \n"))
        XCTAssertEqual(try ProviderConfig.serverKey(fromField: " mkey:" + String(repeating: "AB", count: 32) + " "),
                       "mkey:" + String(repeating: "ab", count: 32), "trimmed and lower-cased (Go accepts either case)")
        let malformed = "Server key must be mkey: and 64 hex digits, as lochness-server key prints it"
        for bad in ["1111111111111111111111111111111111111111111111111111111111111111",
                    "nodekey:" + String(repeating: "1", count: 64),
                    "mkey:" + String(repeating: "1", count: 63),
                    "mkey:" + String(repeating: "1", count: 65),
                    "mkey:" + String(repeating: "g", count: 64),
                    "mkey:" + String(repeating: "1", count: 63) + "\u{FF11}",  // fullwidth 1: Go's encoding/hex refuses it
                    "mkey:" + String(repeating: "1", count: 63) + "\u{FF41}",  // fullwidth a
                    "MKEY:" + String(repeating: "1", count: 64)] {
            XCTAssertThrowsError(try ProviderConfig.serverKey(fromField: bad), bad) { XCTAssertEqual($0.localizedDescription, malformed) }
            XCTAssertThrowsError(try ProviderConfig(serverURL: "http://h", serverKey: bad, hostname: ""), bad)
        }
        XCTAssertThrowsError(try ProviderConfig.serverKey(fromField: "mkey:" + String(repeating: "0", count: 64))) {
            XCTAssertEqual($0.localizedDescription, "Server key is all zeros; leave it empty to trust the server on first use")
        }
    }

    func test_DW_6_5_SavedMalformedServerKeyRefused() {
        XCTAssertThrowsError(try ProviderConfig(dictionary: ["server_url": "http://h", "server_key": "mkey:12"]))
        XCTAssertThrowsError(try ProviderConfig(dictionary: ["server_url": "http://h", "server_key": 7])) {
            XCTAssertEqual($0.localizedDescription, "The saved server key is not text")
        }
    }

    func testServerURL() throws {
        XCTAssertEqual(try ProviderConfig(serverURL: " http://10.0.0.1:8080 ", serverKey: nil, hostname: " a ").serverURL, "http://10.0.0.1:8080")
        XCTAssertEqual(try ProviderConfig(serverURL: "http://h", serverKey: nil, hostname: " a ").hostname, "a")
        for bad in ["", "10.0.0.1:8080", "ftp://h", "http://", "not a url"] {
            XCTAssertThrowsError(try ProviderConfig(serverURL: bad, serverKey: nil, hostname: ""), bad)
        }
    }

    func testHostnameLimits() throws {
        XCTAssertEqual(try ProviderConfig(serverURL: "http://h", serverKey: nil, hostname: String(repeating: "a", count: 255)).hostname.count, 255)
        XCTAssertEqual(try ProviderConfig(serverURL: "http://h", serverKey: nil, hostname: "").hostname, "")
        for bad in [String(repeating: "a", count: 256), "a\u{7}b", String(repeating: "é", count: 128)] {
            XCTAssertThrowsError(try ProviderConfig(serverURL: "http://h", serverKey: nil, hostname: bad)) {
                XCTAssertEqual($0.localizedDescription, "Hostname must be at most 255 bytes with no control characters")
            }
        }
    }

    func testMissingConfig() {
        XCTAssertThrowsError(try ProviderConfig(dictionary: nil)) {
            XCTAssertEqual($0.localizedDescription, "No lochness configuration: open the app and connect from there")
        }
        XCTAssertThrowsError(try ProviderConfig(dictionary: ["hostname": "x"])) {
            XCTAssertEqual($0.localizedDescription, "The saved configuration has no server URL")
        }
    }
}

final class StartConfigTests: XCTestCase {
    private func obj(_ d: Data) throws -> [String: Any] { try XCTUnwrap(JSONSerialization.jsonObject(with: d) as? [String: Any]) }

    func test_DW_6_5_ServerKeyAndForgetOnlyWhenSet() throws {
        let plain = try ProviderConfig(serverURL: "http://h:1", serverKey: nil, hostname: "phone")
        let d = try StartConfig.json(plain, authKey: nil, stateDir: "/g", forgetServer: false)
        XCTAssertEqual(String(decoding: d, as: UTF8.self), #"{"accept_routes":false,"exit_node":"","hostname":"phone","server_url":"http:\/\/h:1","state_dir":"\/g","v":1}"#)

        let pinned = try ProviderConfig(serverURL: "http://h:1", serverKey: Golden.pinned, hostname: "phone")
        let o = try obj(StartConfig.json(pinned, authKey: "lnauth-secret", stateDir: "/g", forgetServer: true))
        XCTAssertEqual(o["server_key"] as? String, Golden.pinned)
        XCTAssertEqual(o["forget_server"] as? Bool, true)
        XCTAssertEqual(o["auth_key"] as? String, "lnauth-secret")
        XCTAssertEqual(o.keys.sorted(), ["accept_routes", "auth_key", "exit_node", "forget_server", "hostname", "server_key", "server_url", "state_dir", "v"],
                       "only nebridge.Config's fields (it is strict)")
        XCTAssertNil(try obj(StartConfig.json(plain, authKey: "", stateDir: "/g", forgetServer: false))["auth_key"])
    }
}

final class AppMessageTests: XCTestCase {
    func test_DW_6_1_RoundTrip() throws {
        XCTAssertEqual(String(decoding: AppMessage.status.data, as: UTF8.self), #"{"op":"status"}"#)
        XCTAssertEqual(try AppMessage.decode(AppMessage.status.data), .status)
        let reply = AppMessage.reply(to: AppMessage.status.data) { json(Golden.running) }
        XCTAssertEqual(reply, json(Golden.running), "lc_status JSON passed through")
        guard case .status(let s) = AppMessage.decodeReply(reply) else { return XCTFail("not a status") }
        XCTAssertEqual(s.backendState, "Running")
    }

    func testErrors() {
        XCTAssertEqual(AppMessage.decodeReply(AppMessage.reply(to: AppMessage.status.data) { nil }), .error("no tunnel is running"))
        XCTAssertEqual(AppMessage.decodeReply(AppMessage.reply(to: json(#"{"op":"dance"}"#)) { nil }), .error(#"app message: unknown op "dance""#))
        XCTAssertEqual(AppMessage.decodeReply(AppMessage.reply(to: json(#"{}"#)) { nil }), .error("app message: no op"))
        XCTAssertEqual(AppMessage.decodeReply(AppMessage.reply(to: json("[1]")) { nil }), .error("app message: not a JSON object"))
        XCTAssertEqual(AppMessage.decodeReply(json(#"{"v":1}"#)), .error("status: missing field backend_state"))
    }
}

final class PathEncoderTests: XCTestCase {
    func test_DW_6_1_RoundTrip() throws {
        for p in [PathSnapshot(status: .satisfied, interface: "en0", expensive: false),
                  PathSnapshot(status: .unsatisfied, interface: "", expensive: false),
                  PathSnapshot(status: .requiresConnection, interface: "pdp_ip0", expensive: true)] {
            XCTAssertEqual(try PathEncoder.decode(PathEncoder.encode(p)), p)
        }
    }

    func test_DW_6_1_ExactWireForm() {
        // pathmon's strict decoder takes exactly these four fields.
        XCTAssertEqual(String(decoding: PathEncoder.encode(PathSnapshot(status: .requiresConnection, interface: "pdp_ip0", expensive: true)), as: UTF8.self),
                       #"{"expensive":true,"interface":"pdp_ip0","status":"requiresConnection","v":1}"#)
    }

    func testMalformed() {
        XCTAssertThrowsError(try PathEncoder.decode(json(#"{"v":2,"status":"satisfied","interface":"","expensive":false}"#)))
        XCTAssertThrowsError(try PathEncoder.decode(json(#"{"v":1,"status":"maybe","interface":"","expensive":false}"#)))
    }
}

final class StatusModelTests: XCTestCase {
    private func s(_ js: String) throws -> NodeStatus { try NodeStatus.decode(json(js)) }

    func test_DW_6_1_DecodesRunning() throws {
        let st = try s(Golden.running)
        XCTAssertEqual(st.backendState, "Running")
        XCTAssertEqual(st.serverKey, Golden.pinned)
        XCTAssertEqual(st.selfNode, NodeStatus.Node(id: 3, name: "phone", addresses: ["100.64.0.5/32"]))
        XCTAssertEqual(st.peers?.count, 2)
        XCTAssertEqual(st.bridge?.tunAttached, true)
        XCTAssertEqual(st.bridge?.settingsApplied, true)
        XCTAssertTrue(st.isRegistered)
        XCTAssertNil(StatusModel.warning(for: st))
        XCTAssertEqual(StatusModel.peerLines(for: st), ["mac  100.64.0.1/32  direct 192.168.1.2:41641", "linux  100.64.0.2/32  derp region 1"])
        XCTAssertEqual(StatusModel.summary(for: st), "Running  phone  100.64.0.5/32")
    }

    func test_DW_6_5_KeyChangeWarningWithOfferedKey() throws {
        XCTAssertEqual(StatusModel.warning(for: try s(Golden.keyChange)),
                       Golden.keyWarning + "\nOffered server key: " + Golden.offered + "\nIf you trust it, enter it as Server key and connect.")
    }

    func test_DW_6_5_WarningWithoutOfferedKeyHasNoHint() throws {
        let st = try s(Golden.state("NeedsAuthKey", warning: "the server wants an auth key"))
        XCTAssertEqual(StatusModel.warning(for: st), "the server wants an auth key")
    }

    func test_DW_6_5_StartErrorKinds() throws {
        XCTAssertEqual(StatusModel.warning(for: try s(Golden.startError("server_changed"))),
                       "This phone is registered with another server: enter that server's key, or tap Forget server and connect again")
        XCTAssertEqual(StatusModel.warning(for: try s(Golden.startError("needs_auth_key"))), "Enter a pre-auth key")
        XCTAssertEqual(StatusModel.warning(for: try s(Golden.startError("state"))), "Forgetting the server failed; try again")
        XCTAssertEqual(StatusModel.warning(for: try s(Golden.startError("", message: "open the state dir: denied"))), "open the state dir: denied")
        XCTAssertEqual(StatusModel.warning(for: try s(Golden.startError("brand_new", message: "something new"))), "something new")
    }

    func test_DW_6_5_NoWarning() throws {
        XCTAssertNil(StatusModel.warning(for: try s(Golden.state("Starting"))))
        XCTAssertNil(StatusModel.warning(for: try s(Golden.state("Starting", warning: ""))))
    }

    func test_DW_6_5_LastStatusDecodesTheSame() throws {
        let files = FakeFiles()
        let c = ContainerFiles(dir: URL(fileURLWithPath: "/g"), files: files)
        try c.writeLastStatus(error: "timed out", statusJSON: json(Golden.keyChange))
        let last = try XCTUnwrap(c.readLastStatus())
        XCTAssertEqual(last.status, try s(Golden.keyChange))
        XCTAssertEqual(StatusModel.warning(for: last), StatusModel.warning(for: try s(Golden.keyChange)))
        try c.writeLastStatus(error: "lc_start failed: x", statusJSON: nil)
        let bare = try XCTUnwrap(c.readLastStatus())
        XCTAssertNil(bare.status)
        XCTAssertEqual(StatusModel.warning(for: bare), "lc_start failed: x")
        try c.writeLastStatus(error: "fallback", statusJSON: json(Golden.state("Starting")))
        XCTAssertEqual(StatusModel.warning(for: try XCTUnwrap(c.readLastStatus())), "fallback", "no status text: the error")
    }

    func testPeerLinesAndMinimalStatus() throws {
        let st = try s(#"{"v":1,"backend_state":"Running","peers":[{"id":4,"name":"a","node_key":"x"},{"id":5,"name":"b","node_key":"x","online":true,"addresses":["100.64.0.9/32"],"path":{"kind":"none"}}]}"#)
        XCTAssertEqual(StatusModel.peerLines(for: st), ["a  -  offline", "b  100.64.0.9/32  online"])
        XCTAssertNil(st.bridge)
        XCTAssertEqual(StatusModel.summary(for: try s(#"{"backend_state":"Stopped"}"#)), "Stopped")
    }

    func testRegistered() throws {
        XCTAssertFalse(try s(Golden.state("Starting")).isRegistered)
        XCTAssertTrue(try s(Golden.state("Starting", selfID: 9)).isRegistered)
        XCTAssertTrue(try s(Golden.state("Running")).isRegistered)
    }
}
