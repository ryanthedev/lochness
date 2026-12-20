import Foundation

/// lc_status's JSON: {"v":1, <localapi.Status fields>, "bridge":{...}}.
/// Fields Go omits when empty are optional here; unknown fields are ignored.
public struct NodeStatus: Decodable, Equatable {
    public struct Node: Decodable, Equatable {
        public var id: UInt64?
        public var name: String?
        public var addresses: [String]?
    }

    /// How the peer is reached (localapi.PeerPath): kind "direct" (addr
    /// the UDP endpoint) or "derp" (region the relay's); latencyMS the
    /// last confirming pong's round trip (nil or 0 = unknown), lastPong
    /// its RFC 3339 time (nil until disco confirmed the path).
    public struct Path: Decodable, Equatable {
        public var kind: String?
        public var addr: String?
        public var region: Int?
        public var latencyMS: Double?
        public var lastPong: String?

        enum CodingKeys: String, CodingKey {
            case kind, addr, region, latencyMS = "latency_ms", lastPong = "last_pong"
        }

        public init(kind: String? = nil, addr: String? = nil, region: Int? = nil, latencyMS: Double? = nil, lastPong: String? = nil) {
            (self.kind, self.addr, self.region, self.latencyMS, self.lastPong) = (kind, addr, region, latencyMS, lastPong)
        }
    }

    public struct Peer: Decodable, Equatable {
        public var id: UInt64
        public var name: String
        public var addresses: [String]?
        public var online: Bool?
        public var path: Path?
        /// The subnet routes the peer serves; 0.0.0.0/0 and ::/0 = an
        /// approved exit node.
        public var routes: [String]?

        /// The peer offers an approved exit node: both default routes, as
        /// Go's netaddr.HasExitOffer requires (one alone is refused there).
        public var offersExitNode: Bool { TunnelSettings.defaultRoutes.allSatisfy((routes ?? []).contains) }
    }

    public struct StartError: Decodable, Equatable {
        public var kind: String
        public var message: String
    }

    public struct Bridge: Decodable, Equatable {
        public var tunAttached = false
        public var settingsApplied = false
        public var settingsUnconfirmed = false
        public var forgetDone = false
        public var startError: StartError?
        /// Device bring-up diagnostics: the last scanned settings answer
        /// found the utun fd (nil before one), the attached utun's name,
        /// how often the fd changed across applies, the path's interface.
        public var fdScanOK: Bool?
        public var utunName = ""
        public var fdChanges = 0
        public var defaultInterface = ""
        /// Roaming and sleep (Phase 8): the map stream delivered an
        /// envelope and was not dropped since (clears reasserting); the
        /// last sleep's wall-minus-monotonic gap in ms (nil before one).
        public var controlLive = false
        public var lastWakeGapMS: Int64?
        /// Post-baseline link change sequence delivered by pathmon and the
        /// highest sequence Backend.watchLinks finished handling (Rebind +
        /// reopenIfGone).
        public var linkSeq: UInt64 = 0
        public var linkProcessed: UInt64 = 0
        /// Counters (Phase 8 evidence): path updates taken, wakes, and
        /// Paths.Rebind calls (link changes and wakes).
        public var linkChanges = 0
        public var wakes = 0
        public var rebinds: UInt64 = 0
        /// Runtime diagnostics reported by Go's nebridge.BridgeStatus.
        public var goroutines = 0
        public var heapBytes: UInt64 = 0
        /// Why the configured exit node is not used ("" none), and the
        /// packets dropped for no peer (a chosen exit node missing).
        public var exitNodeError = ""
        public var noPeerDropped: UInt64 = 0

        enum CodingKeys: String, CodingKey {
            case tunAttached = "tun_attached", settingsApplied = "settings_applied"
            case settingsUnconfirmed = "settings_unconfirmed", forgetDone = "forget_done", startError = "start_error"
            case fdScanOK = "fd_scan_ok", utunName = "utun_name", fdChanges = "fd_changes", defaultInterface = "default_interface"
            case controlLive = "control_live", lastWakeGapMS = "last_wake_gap_ms"
            case linkSeq = "link_seq", linkProcessed = "link_processed"
            case linkChanges = "link_changes", wakes, rebinds
            case goroutines, heapBytes = "heap_bytes"
            case exitNodeError = "exit_node_error", noPeerDropped = "no_peer_dropped"
        }

        public init() {}

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            tunAttached = try c.decodeIfPresent(Bool.self, forKey: .tunAttached) ?? false
            settingsApplied = try c.decodeIfPresent(Bool.self, forKey: .settingsApplied) ?? false
            settingsUnconfirmed = try c.decodeIfPresent(Bool.self, forKey: .settingsUnconfirmed) ?? false
            forgetDone = try c.decodeIfPresent(Bool.self, forKey: .forgetDone) ?? false
            startError = try c.decodeIfPresent(StartError.self, forKey: .startError)
            fdScanOK = try c.decodeIfPresent(Bool.self, forKey: .fdScanOK)
            utunName = try c.decodeIfPresent(String.self, forKey: .utunName) ?? ""
            fdChanges = try c.decodeIfPresent(Int.self, forKey: .fdChanges) ?? 0
            defaultInterface = try c.decodeIfPresent(String.self, forKey: .defaultInterface) ?? ""
            controlLive = try c.decodeIfPresent(Bool.self, forKey: .controlLive) ?? false
            lastWakeGapMS = try c.decodeIfPresent(Int64.self, forKey: .lastWakeGapMS)
            linkSeq = try c.decodeIfPresent(UInt64.self, forKey: .linkSeq) ?? 0
            linkProcessed = try c.decodeIfPresent(UInt64.self, forKey: .linkProcessed) ?? 0
            linkChanges = try c.decodeIfPresent(Int.self, forKey: .linkChanges) ?? 0
            wakes = try c.decodeIfPresent(Int.self, forKey: .wakes) ?? 0
            rebinds = try c.decodeIfPresent(UInt64.self, forKey: .rebinds) ?? 0
            goroutines = try c.decodeIfPresent(Int.self, forKey: .goroutines) ?? 0
            heapBytes = try c.decodeIfPresent(UInt64.self, forKey: .heapBytes) ?? 0
            exitNodeError = try c.decodeIfPresent(String.self, forKey: .exitNodeError) ?? ""
            noPeerDropped = try c.decodeIfPresent(UInt64.self, forKey: .noPeerDropped) ?? 0
        }
    }

    public var backendState: String
    public var serverURL: String?
    public var serverKey: String?
    public var offeredServerKey: String?
    public var selfNode: Node?
    public var peers: [Peer]?
    public var warning: String?
    /// The node's conditions the user may want to fix while it runs (the
    /// core's Status.Warnings: an exit node missing, routes not served,
    /// accepted routes covering the LAN), one line each.
    public var warnings: [String]?
    public var lastError: String?
    public var bridge: Bridge?

    enum CodingKeys: String, CodingKey {
        case backendState = "backend_state", serverURL = "server_url", serverKey = "server_key"
        case offeredServerKey = "offered_server_key", selfNode = "self", peers, warning, warnings
        case lastError = "last_error", bridge
    }

    /// Backend states (localapi).
    public static let running = "Running", needsAuthKey = "NeedsAuthKey"

    public static func decode(_ data: Data) throws -> NodeStatus {
        try decodeJSON(NodeStatus.self, from: data, what: "status")
    }

    /// The node holds a registration: the pre-auth key is no longer needed.
    public var isRegistered: Bool { backendState == NodeStatus.running || (selfNode?.id ?? 0) != 0 }
}

/// The texts the app shows for a status (connected, or read back from
/// last-status.json while disconnected).
public enum StatusModel {
    static let keyChangeHint = "If you trust it, enter it as Server key and connect."
    static let startErrorTexts = [
        "server_changed": "This phone is registered with another server: enter that server's key, or tap Forget server and connect again",
        "needs_auth_key": "Enter a pre-auth key",
        "state": "Forgetting the server failed; try again",
    ]

    /// The node core's expiry warning ends in "run lochness up
    /// --force-reauth" (internal/node/core whyKeyExpired); the app shows
    /// expiredText in its place.
    static let expiredMark = "--force-reauth"
    static let expiredText = "This phone's node key expired: type a fresh pre-auth key under Re-authenticate and tap Re-authenticate"

    /// The node core's exit-node warnings (internal/node/core exitWarning)
    /// end in the desktop CLI's way out; the app names its own picker
    /// instead (Go's nebridge test pins the text, desktopExitHint).
    static let exitHintMark = #"(lochness up --exit-node "" stops using an exit node)"#
    static let exitHintText = "(pick another exit node or None under Exit node and routes, then Connect)"

    /// The warning line: the core's warning (the expiry one names the
    /// Re-authenticate action instead) (with the offered key and the
    /// key-change hint only while a server key is offered; the warning is
    /// also set in the need-auth state), the node's warnings (one line
    /// each; an exit-node one names the app's picker in place of the
    /// desktop command), why the chosen exit node is not used (Go then
    /// leaves out the core's exit warning: one line), and the start error by
    /// kind (an empty or unknown kind falls back to its message). nil:
    /// nothing to say. Status texts never carry a secret: the auth key is
    /// not in lc_status (Go tests that).
    public static func warning(for s: NodeStatus) -> String? {
        var lines: [String] = []
        let expired = s.warning?.contains(expiredMark) ?? false
        if expired {
            // The core's text names the desktop CLI; the phone has a button.
            lines.append(expiredText)
        } else if let w = s.warning, !w.isEmpty {
            lines.append(w)
            if let offered = s.offeredServerKey, !offered.isEmpty {
                lines.append("Offered server key: \(offered)")
                lines.append(keyChangeHint)
            }
        }
        lines += (s.warnings ?? []).filter { !$0.isEmpty }.map { $0.replacingOccurrences(of: exitHintMark, with: exitHintText) }
        // Go's text is whole: "Exit node X refused: why. Internet is blocked
        // until you pick another exit node or turn it off." (none stored:
        // it fails closed, plan 4 row 89) or "... Exit node Y stays in use."
        if let e = s.bridge?.exitNodeError, !e.isEmpty {
            lines.append(e)
        }
        if let e = s.bridge?.startError, !(expired && e.kind == "needs_auth_key") {
            lines.append(startErrorTexts[e.kind] ?? e.message)
        }
        return lines.isEmpty ? nil : lines.joined(separator: "\n")
    }

    /// One line per peer: name, first address, and how it is reached.
    public static func peerLines(for s: NodeStatus) -> [String] {
        (s.peers ?? []).map { p in
            var parts = [p.name, p.addresses?.first ?? "-"]
            switch p.path?.kind {
            case "direct"?: parts.append("direct \(p.path?.addr ?? "")")
            case "derp"?: parts.append("derp region \(p.path?.region ?? 0)")
            default: parts.append(p.online == true ? "online" : "offline")
            }
            return parts.joined(separator: "  ")
        }
    }

    /// The summary line: state, own name and address.
    public static func summary(for s: NodeStatus) -> String {
        var parts = [s.backendState]
        if let n = s.selfNode?.name, !n.isEmpty { parts.append(n) }
        if let a = s.selfNode?.addresses?.first { parts.append(a) }
        return parts.joined(separator: "  ")
    }
}

/// The device bring-up diagnostics as one line (docs/ios.md), for the
/// extension's log and the app's status section.
public enum Diagnostics {
    public static let fdScanHint = "The utun fd scan found no utun: see docs/ios.md, \"fd scan\"."

    public static func line(for s: NodeStatus) -> String {
        let b = s.bridge ?? NodeStatus.Bridge()
        let scan = b.fdScanOK.map { $0 ? "ok" : "failed" } ?? "not run"
        return ["diagnostics: state \(s.backendState)",
                "registered \(s.isRegistered ? "yes" : "no")",
                "fd scan \(scan)",
                "utun \(b.utunName.isEmpty ? "none" : b.utunName)",
                "fd changes \(b.fdChanges)",
                "default interface \(b.defaultInterface.isEmpty ? "none" : b.defaultInterface)"].joined(separator: ", ")
    }

    /// The roaming and sleep counters as one line (docs/ios.md M-8.1,
    /// M-8.2): logged at every wake and when they change.
    public static func roamingLine(for s: NodeStatus) -> String {
        let b = s.bridge ?? NodeStatus.Bridge()
        return ["roaming: link changes \(b.linkChanges)",
                "wakes \(b.wakes)",
                "rebinds \(b.rebinds)",
                "last_wake_gap_ms \(b.lastWakeGapMS.map(String.init) ?? "none")",
                "control_live \(b.controlLive)"].joined(separator: ", ")
    }
}

/// Logs the diagnostics line only when it differs from the last one
/// logged (the app polls the status every 2 s).
public final class DiagnosticsLog {
    private var last: String?
    private let log: LogFunc

    public init(log: @escaping LogFunc) { self.log = log }

    private var lastRoaming: String?

    public func note(_ s: NodeStatus) {
        let line = Diagnostics.line(for: s)
        if line != last {
            last = line
            log(line)
        }
        noteRoaming(s, always: false)
    }

    /// Logs the roaming line when it changed, or with always (a wake).
    public func noteRoaming(_ s: NodeStatus, always: Bool) {
        let line = Diagnostics.roamingLine(for: s)
        guard always || line != lastRoaming else { return }
        lastRoaming = line
        log(line)
    }
}
