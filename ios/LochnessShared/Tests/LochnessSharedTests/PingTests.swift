import Foundation
@testable import LochnessShared
import XCTest

/// The per-peer ping and path health: the ping app message and its reply,
/// the status's path latency, health tones and the latency pill.
final class PingTests: XCTestCase {
    private func data(_ s: String) -> Data { Data(s.utf8) }

    // The ping message: encoded with its target, answered through the ping
    // closure (trimmed), refused when empty or unanswered.
    func testPingMessageAndReply() throws {
        let msg = AppMessage.ping("100.64.0.9").data
        XCTAssertEqual(String(decoding: msg, as: UTF8.self), #"{"op":"ping","target":"100.64.0.9"}"#)
        XCTAssertEqual(try AppMessage.decode(msg), .ping("100.64.0.9"))
        XCTAssertThrowsError(try AppMessage.decode(data(#"{"op":"ping"}"#)))

        var asked: [String] = []
        let pong = #"{"v":1,"peer_name":"exit","peer_ip":"100.64.0.9","kind":"direct","addr":"192.0.2.9:41641","latency_ms":14.2}"#
        let reply = AppMessage.reply(to: AppMessage.ping(" 100.64.0.9 ").data, status: { nil }, ping: { t in
            asked.append(t)
            return self.data(pong)
        })
        XCTAssertEqual(asked, ["100.64.0.9"])
        XCTAssertEqual(String(decoding: reply, as: UTF8.self), pong)
        XCTAssertEqual(AppMessage.pingState(reply), .result(kind: "direct", latencyMS: 14.2))

        let empty = AppMessage.reply(to: AppMessage.ping("  ").data, status: { nil }, ping: { _ in XCTFail("pinged"); return nil })
        XCTAssertEqual(AppMessage.pingState(empty), .failed("pick a peer to ping"))
        let none = AppMessage.reply(to: AppMessage.ping("exit").data, status: { nil })
        XCTAssertEqual(AppMessage.pingState(none), .failed("no answer: no tunnel is running, or the target is over 253 bytes"))
    }

    // lc_ping's JSON as a row state: a pong over either path, Go's error,
    // no reply, and malformed replies.
    func testPingState() {
        XCTAssertEqual(AppMessage.pingState(data(#"{"v":1,"peer_name":"lan2","kind":"derp","region":900,"latency_ms":42}"#)),
                       .result(kind: "derp", latencyMS: 42))
        XCTAssertEqual(AppMessage.pingState(data(#"{"v":1,"peer_name":"lan2","peer_ip":"100.64.0.2","error":"connmgr: no pong from [abc]: context deadline exceeded"}"#)),
                       .failed("connmgr: no pong from [abc]: context deadline exceeded"))
        XCTAssertEqual(AppMessage.pingState(nil), .failed("no reply from the extension"))
        for bad in ["not json", #"{"v":1}"#, #"{"v":1,"kind":"direct"}"#, #"{"v":1,"kind":"carrier-pigeon","latency_ms":3}"#, #"{"v":1,"kind":"direct","latency_ms":0}"#] {
            XCTAssertEqual(AppMessage.pingState(data(bad)), .failed("ping: malformed reply"), bad)
        }
        let decoded = try? JSONDecoder().decode(AppMessage.PingReply.self, from: data(#"{"v":1,"peer_name":"lan2","peer_ip":"100.64.0.2","kind":"direct","addr":"192.0.2.2:41641","region":0,"latency_ms":1.5}"#))
        XCTAssertEqual(decoded, AppMessage.PingReply(peerName: "lan2", peerIP: "100.64.0.2", kind: "direct", addr: "192.0.2.2:41641", region: 0, latencyMS: 1.5))
    }

    func testPeerPingStateTextAndHealth() {
        XCTAssertNil(PeerPingState.idle.text)
        XCTAssertNil(PeerPingState.pinging.text)
        XCTAssertTrue(PeerPingState.pinging.isPinging)
        XCTAssertFalse(PeerPingState.idle.isPinging)
        XCTAssertEqual(PeerPingState.result(kind: "direct", latencyMS: 14.2).text, "Direct · 14 ms")
        XCTAssertEqual(PeerPingState.result(kind: "derp", latencyMS: 42).text, "DERP · 42 ms")
        XCTAssertEqual(PeerPingState.failed("no pong").text, "no pong")
        XCTAssertEqual(PeerPingState.result(kind: "direct", latencyMS: 14.2).health, .good)
        XCTAssertEqual(PeerPingState.result(kind: "derp", latencyMS: 4).health, .poor)
        XCTAssertEqual(PeerPingState.failed("x").health, .unknown)
        XCTAssertEqual(PeerPingState.pinging.health, .unknown)
    }

    // The status's path decodes latency_ms and last_pong; Go omits both
    // until disco confirmed the path.
    func testPathLatencyDecodes() throws {
        let s = try NodeStatus.decode(data(#"""
        {"v":1,"backend_state":"Running","peers":[
          {"id":1,"name":"a","online":true,"path":{"kind":"direct","addr":"192.0.2.1:41641","last_pong":"2026-12-19T22:00:00Z","latency_ms":14.2}},
          {"id":2,"name":"b","online":true,"path":{"kind":"derp","region":900}}
        ]}
        """#))
        XCTAssertEqual(s.peers?[0].path, NodeStatus.Path(kind: "direct", addr: "192.0.2.1:41641", latencyMS: 14.2, lastPong: "2026-12-19T22:00:00Z"))
        XCTAssertEqual(s.peers?[1].path, NodeStatus.Path(kind: "derp", region: 900))
    }

    // Green under 80 ms direct, yellow under 200 ms direct, orange from
    // 200 ms or over a relay at any latency, muted when unknown.
    func testHealthBoundaries() {
        XCTAssertEqual(PeerHealth.of(kind: "direct", latencyMS: 0.3), .good)
        XCTAssertEqual(PeerHealth.of(kind: "direct", latencyMS: 79.9), .good)
        XCTAssertEqual(PeerHealth.of(kind: "direct", latencyMS: 80), .fair)
        XCTAssertEqual(PeerHealth.of(kind: "direct", latencyMS: 199.9), .fair)
        XCTAssertEqual(PeerHealth.of(kind: "direct", latencyMS: 200), .poor)
        XCTAssertEqual(PeerHealth.of(kind: "direct", latencyMS: 900), .poor)
        XCTAssertEqual(PeerHealth.of(kind: "derp", latencyMS: 5), .poor)
        XCTAssertEqual(PeerHealth.of(kind: "derp", latencyMS: nil), .poor)
        XCTAssertEqual(PeerHealth.of(kind: "direct", latencyMS: nil), .unknown)
        XCTAssertEqual(PeerHealth.of(kind: "direct", latencyMS: 0), .unknown)
        XCTAssertEqual(PeerHealth.of(kind: nil, latencyMS: nil), .unknown)
        XCTAssertEqual(PeerHealth.of(kind: "direct", latencyMS: 10, isOnline: false), .unknown)
    }

    func testLatencyText() {
        XCTAssertEqual(LatencyText.format(0.3), "0.3 ms")
        XCTAssertEqual(LatencyText.format(1.5), "1.5 ms")
        XCTAssertEqual(LatencyText.format(9.9), "9.9 ms")
        XCTAssertEqual(LatencyText.format(9.96), "10 ms")
        XCTAssertEqual(LatencyText.format(14.2), "14 ms")
        XCTAssertEqual(LatencyText.format(42.5), "43 ms")
        XCTAssertEqual(LatencyText.pill(kind: "direct", latencyMS: 14.2), "Direct · 14 ms")
        XCTAssertEqual(LatencyText.pill(kind: "derp", latencyMS: 42), "DERP · 42 ms")
        XCTAssertEqual(LatencyText.pill(kind: "direct", latencyMS: nil), "Direct")
        XCTAssertEqual(LatencyText.pill(kind: "derp", latencyMS: 0), "DERP")
        XCTAssertNil(LatencyText.pill(kind: nil, latencyMS: 3))
    }

    // Every row carries its health and path+latency pill and ping target.
    func testPeerRowsCarryHealthAndLatency() throws {
        let s = try NodeStatus.decode(data(#"""
        {"v":1,"backend_state":"Running","peers":[
          {"id":1,"name":"near","addresses":["100.64.0.1/32"],"online":true,"path":{"kind":"direct","addr":"192.0.2.1:41641","latency_ms":14.2}},
          {"id":2,"name":"mid","addresses":["100.64.0.2/32"],"online":true,"path":{"kind":"direct","addr":"192.0.2.2:41641","latency_ms":120}},
          {"id":3,"name":"relay","addresses":["100.64.0.3/32"],"online":true,"path":{"kind":"derp","region":900,"latency_ms":42}},
          {"id":4,"name":"untimed","addresses":["100.64.0.4/32"],"online":true,"path":{"kind":"direct","addr":"192.0.2.4:41641"}},
          {"id":5,"name":"pathless","online":true},
          {"id":6,"name":"gone","addresses":["100.64.0.6/32"],"online":false}
        ]}
        """#))
        let rows = PeerDirectory.sections(peers: s.peers ?? [], selectedExitNode: "", query: "").flatMap(\.peers)
        let by = Dictionary(uniqueKeysWithValues: rows.map { ($0.name, $0) })
        let want: [String: (String, PeerHealth)] = [
            "near": ("Direct · 14 ms", .good),
            "mid": ("Direct · 120 ms", .fair),
            "relay": ("DERP · 42 ms", .poor),
            "untimed": ("Direct", .unknown),
            "pathless": ("No path", .unknown),
            "gone": ("Offline", .unknown),
        ]
        XCTAssertEqual(rows.count, want.count)
        for (name, w) in want {
            XCTAssertEqual(by[name]?.pathLatencyLabel, w.0, name)
            XCTAssertEqual(by[name]?.health, w.1, name)
        }
        XCTAssertEqual(by["near"]?.latencyMS, 14.2)
        XCTAssertEqual(by["near"]?.pingTarget, "100.64.0.1")
        XCTAssertNil(by["pathless"]?.pingTarget)
        XCTAssertNil(PeerRow(id: 9, name: "z", ip: "1.2.3.4", magicDNSName: "z", isOnline: true, pathBadge: .direct(nil),
                             isExitNode: false, offersExitNode: false, latencyMS: 0).latencyMS)
    }
}
