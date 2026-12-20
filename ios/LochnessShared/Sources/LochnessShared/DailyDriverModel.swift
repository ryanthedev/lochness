import Foundation

/// Formats overlay addresses for display and tap-to-copy (strips CIDR suffix).
public enum OverlayAddress {
    /// Strips a trailing `/prefix` (e.g. `100.64.0.5/32` -> `100.64.0.5`).
    public static func display(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let slash = trimmed.firstIndex(of: "/") else { return trimmed }
        return String(trimmed[..<slash])
    }
}

/// High-level connection pill for the daily-driver status card.
public struct StatusPill: Equatable {
    public enum Tone: Equatable {
        case connected
        case connecting
        case warning
        case disconnected
    }

    public let label: String
    public let tone: Tone

    public init(label: String, tone: Tone) {
        self.label = label
        self.tone = tone
    }

    public static func resolve(
        phase: VPNPhase,
        isConnected: Bool,
        isReasserting: Bool,
        isForgotten: Bool,
        backendState: String?,
        isConfigured: Bool
    ) -> StatusPill {
        if isForgotten {
            return StatusPill(label: "Server Forgotten", tone: .disconnected)
        }
        if backendState == NodeStatus.needsAuthKey {
            return StatusPill(label: "Needs Auth", tone: .warning)
        }
        if isReasserting {
            return StatusPill(label: "Reasserting", tone: .warning)
        }
        if isConnected {
            if backendState == NodeStatus.running {
                return StatusPill(label: "Connected", tone: .connected)
            }
            if let backendState, !backendState.isEmpty {
                return StatusPill(label: backendState == "Starting" ? "Connecting" : backendState, tone: .connecting)
            }
            return StatusPill(label: "Connected", tone: .connected)
        }
        switch phase {
        case .on:
            return StatusPill(label: "Connecting", tone: .connecting)
        case .stopping:
            return StatusPill(label: "Disconnecting", tone: .connecting)
        case .off:
            return StatusPill(label: isConfigured ? "Disconnected" : "Not Configured", tone: .disconnected)
        }
    }
}

/// One-tap recovery action attached to a warning banner.
public enum WarningAction: Equatable {
    case turnOffExitNode
    case reauthenticate
    case openSettings

    public var buttonTitle: String {
        switch self {
        case .turnOffExitNode: return "Turn Off Exit Node"
        case .reauthenticate: return "Re-authenticate"
        case .openSettings: return "Open Settings"
        }
    }
}

/// An actionable or informational banner shown at the top of the main screen.
public struct WarningBanner: Equatable, Identifiable {
    public let id: String
    public let message: String
    public let action: WarningAction?

    public init(id: String, message: String, action: WarningAction?) {
        self.id = id
        self.message = message
        self.action = action
    }
}

/// Classifies status warnings and errors into structured banners with one-tap
/// recovery actions where applicable.
public enum WarningClassifier {
    public static func banners(
        status: NodeStatus?,
        selectedExitNode: String,
        fallbackWarning: String?,
        error: String?
    ) -> [WarningBanner] {
        var out: [WarningBanner] = []

        if let s = status {
            let expired = s.warning?.contains(StatusModel.expiredMark) ?? false
            let needsAuth = expired
                || s.backendState == NodeStatus.needsAuthKey
                || s.bridge?.startError?.kind == "needs_auth_key"
            let serverChanged = !(s.offeredServerKey ?? "").isEmpty
                || s.bridge?.startError?.kind == "server_changed"

            // 1. Exit-node refusal or warning (one-tap "Turn Off Exit Node").
            let hasSelectedExit = !selectedExitNode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            if let exitErr = s.bridge?.exitNodeError, !exitErr.isEmpty {
                out.append(WarningBanner(
                    id: "exit-node-error",
                    message: exitErr,
                    action: .turnOffExitNode
                ))
            }
            for (idx, raw) in (s.warnings ?? []).enumerated() where !raw.isEmpty {
                let text = raw.replacingOccurrences(of: StatusModel.exitHintMark, with: StatusModel.exitHintText)
                let isExitWarning = raw.contains(StatusModel.exitHintMark)
                    || raw.localizedCaseInsensitiveContains("exit node")
                let action: WarningAction? = (isExitWarning && hasSelectedExit) ? .turnOffExitNode : nil
                out.append(WarningBanner(id: "warning-\(idx)", message: text, action: action))
            }

            // 2. Expired node key / auth required (one-tap "Re-authenticate").
            if expired {
                out.append(WarningBanner(
                    id: "expired-key",
                    message: StatusModel.expiredText,
                    action: .reauthenticate
                ))
            } else if let w = s.warning, !w.isEmpty {
                var lines = [w]
                if let offered = s.offeredServerKey, !offered.isEmpty {
                    lines.append("Offered server key: \(offered)")
                    lines.append(StatusModel.keyChangeHint)
                }
                let action: WarningAction? = serverChanged ? .openSettings : (needsAuth ? .reauthenticate : nil)
                out.append(WarningBanner(
                    id: "core-warning",
                    message: lines.joined(separator: "\n"),
                    action: action
                ))
            }

            // 3. Start error (unless already covered by expired-key).
            if let startErr = s.bridge?.startError, !(expired && startErr.kind == "needs_auth_key") {
                let text = StatusModel.startErrorTexts[startErr.kind] ?? startErr.message
                let action: WarningAction?
                switch startErr.kind {
                case "needs_auth_key": action = .reauthenticate
                case "server_changed": action = .openSettings
                default: action = nil
                }
                if !out.contains(where: { $0.message == text }) {
                    out.append(WarningBanner(id: "start-error-\(startErr.kind)", message: text, action: action))
                }
            }
        } else if let fallback = fallbackWarning, !fallback.isEmpty {
            let action: WarningAction?
            if fallback.contains(StatusModel.expiredText) || fallback.contains(StatusModel.expiredMark) {
                action = .reauthenticate
            } else if fallback.localizedCaseInsensitiveContains("exit node")
                        && !selectedExitNode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                action = .turnOffExitNode
            } else if fallback.contains("server_changed") || fallback.contains("Offered server key:") {
                action = .openSettings
            } else {
                action = nil
            }
            out.append(WarningBanner(id: "fallback-warning", message: fallback, action: action))
        }

        if let err = error, !err.isEmpty {
            if !out.contains(where: { $0.message == err }) {
                out.append(WarningBanner(id: "app-error", message: err, action: nil))
            }
        }

        return out
    }
}

/// Path transport badge for a peer row.
public enum PeerPathBadge: Equatable {
    case direct(String?)
    case derp(Int?)
    case none

    public var label: String {
        switch self {
        case .direct: return "Direct"
        case .derp: return "DERP"
        case .none: return ""
        }
    }

    public var detail: String? {
        switch self {
        case .direct(let addr):
            guard let addr, !addr.isEmpty else { return nil }
            return addr
        case .derp(let region):
            guard let region, region > 0 else { return nil }
            return "Region \(region)"
        case .none:
            return nil
        }
    }
}

/// The path kinds of localapi (PeerPath.Kind, PingResult.Kind).
public enum PathKind {
    public static let direct = "direct", derp = "derp"

    /// The pill's word for kind: "Direct", "DERP", or nil for another.
    public static func label(_ kind: String?) -> String? {
        switch kind {
        case direct?: return "Direct"
        case derp?: return "DERP"
        default: return nil
        }
    }
}

/// A round trip in milliseconds as the app shows it: one decimal below
/// 10 ms ("0.4 ms", "1.5 ms"), so a LAN round trip never reads "0 ms";
/// whole milliseconds from 10 ms on ("14 ms").
public enum LatencyText {
    public static func format(_ ms: Double) -> String {
        if ms < 9.95 {
            return String(format: "%.1f ms", ms)
        }
        return "\(Int(ms.rounded())) ms"
    }

    /// "Direct · 14 ms", or the kind's word alone when the round trip is
    /// unknown (nil or 0); nil for an unknown kind.
    public static func pill(kind: String?, latencyMS: Double?) -> String? {
        guard let word = PathKind.label(kind) else { return nil }
        guard let ms = latencyMS, ms > 0 else { return word }
        return "\(word) · \(format(ms))"
    }
}

/// How healthy a peer's path is, for the row's dot and pill tone: good
/// (green) a direct path under 80 ms, fair (yellow) a direct one under
/// 200 ms, poor (orange) a direct one from 200 ms or any DERP relay,
/// unknown (muted) offline, no path, or a direct path not yet timed.
public enum PeerHealth: Equatable {
    case good
    case fair
    case poor
    case unknown

    public static let goodBelowMS = 80.0, fairBelowMS = 200.0

    public static func of(kind: String?, latencyMS: Double?, isOnline: Bool = true) -> PeerHealth {
        guard isOnline else { return .unknown }
        switch kind {
        case PathKind.derp?:
            return .poor
        case PathKind.direct?:
            guard let ms = latencyMS, ms > 0 else { return .unknown }
            if ms < goodBelowMS { return .good }
            if ms < fairBelowMS { return .fair }
            return .poor
        default:
            return .unknown
        }
    }
}

/// A peer row's on-demand ping: not asked, waiting for the pong, the
/// pong's path and round trip, or why none came.
public enum PeerPingState: Equatable {
    case idle
    case pinging
    case result(kind: String, latencyMS: Double)
    case failed(String)

    public var isPinging: Bool { self == .pinging }

    /// The row's live result line: "Direct · 14 ms", the error, or nil
    /// (idle or pinging: the spinner shows instead).
    public var text: String? {
        switch self {
        case .idle, .pinging: return nil
        case .result(let kind, let ms): return LatencyText.pill(kind: kind, latencyMS: ms) ?? LatencyText.format(ms)
        case .failed(let why): return why
        }
    }

    /// The result's health; unknown while idle, pinging or failed.
    public var health: PeerHealth {
        if case .result(let kind, let ms) = self { return PeerHealth.of(kind: kind, latencyMS: ms) }
        return .unknown
    }
}

/// View model for a single peer in the daily-driver Peers list.
public struct PeerRow: Equatable, Identifiable {
    public let id: UInt64
    public let name: String
    public let ip: String
    public let magicDNSName: String
    public let isOnline: Bool
    public let pathBadge: PeerPathBadge
    public let isExitNode: Bool
    public let offersExitNode: Bool
    /// The path's last pong round trip (nil = unknown) and time.
    public let latencyMS: Double?
    public let lastPong: String?

    public init(
        id: UInt64,
        name: String,
        ip: String,
        magicDNSName: String,
        isOnline: Bool,
        pathBadge: PeerPathBadge,
        isExitNode: Bool,
        offersExitNode: Bool,
        latencyMS: Double? = nil,
        lastPong: String? = nil
    ) {
        self.id = id
        self.name = name
        self.ip = ip
        self.magicDNSName = magicDNSName
        self.isOnline = isOnline
        self.pathBadge = pathBadge
        self.isExitNode = isExitNode
        self.offersExitNode = offersExitNode
        self.latencyMS = latencyMS.flatMap { $0 > 0 ? $0 : nil }
        self.lastPong = lastPong
    }

    private var pathKind: String? {
        switch pathBadge {
        case .direct: return PathKind.direct
        case .derp: return PathKind.derp
        case .none: return nil
        }
    }

    /// The row's dot and pill tone.
    public var health: PeerHealth { PeerHealth.of(kind: pathKind, latencyMS: latencyMS, isOnline: isOnline) }

    /// The path+latency pill: "Direct · 14 ms", "DERP · 42 ms", "Direct"
    /// (not yet timed), "No path" (online, no path yet) or "Offline".
    public var pathLatencyLabel: String {
        if let pill = LatencyText.pill(kind: pathKind, latencyMS: latencyMS) { return pill }
        return isOnline ? "No path" : "Offline"
    }

    /// What a ping of this peer is sent to: its overlay address (a name
    /// may match several peers), nil when it has none.
    public var pingTarget: String? { ip == "-" || ip.isEmpty ? nil : ip }
}

/// Grouped section of peers (Online or Offline).
public struct PeerSection: Equatable, Identifiable {
    public let id: String
    public let title: String
    public let isOnline: Bool
    public let peers: [PeerRow]

    public init(id: String, title: String, isOnline: Bool, peers: [PeerRow]) {
        self.id = id
        self.title = title
        self.isOnline = isOnline
        self.peers = peers
    }
}

/// Transforms `NodeStatus.Peer` values into searchable, Online/Offline-grouped
/// `PeerSection`s with path and exit-node badges.
public enum PeerDirectory {
    public static func sections(
        peers: [NodeStatus.Peer],
        selectedExitNode: String,
        query: String,
        dnsSuffix: String? = nil
    ) -> [PeerSection] {
        let trimmedExit = selectedExitNode.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedQuery = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let cleanSuffix = dnsSuffix?.trimmingCharacters(in: CharacterSet(charactersIn: ". \t\r\n")) ?? ""

        let rows: [PeerRow] = peers.map { p in
            let ip = p.addresses?.first.map(OverlayAddress.display) ?? "-"
            let fqdn = cleanSuffix.isEmpty ? p.name : "\(p.name).\(cleanSuffix)"
            let badge: PeerPathBadge
            switch p.path?.kind {
            case "direct"?: badge = .direct(p.path?.addr)
            case "derp"?: badge = .derp(p.path?.region)
            default: badge = .none
            }
            return PeerRow(
                id: p.id,
                name: p.name,
                ip: ip,
                magicDNSName: fqdn,
                isOnline: p.online == true,
                pathBadge: badge,
                isExitNode: !trimmedExit.isEmpty && p.name == trimmedExit,
                offersExitNode: p.offersExitNode,
                latencyMS: p.path?.latencyMS,
                lastPong: p.path?.lastPong
            )
        }

        let filtered: [PeerRow]
        if trimmedQuery.isEmpty {
            filtered = rows
        } else {
            filtered = rows.filter { row in
                if row.name.lowercased().contains(trimmedQuery) { return true }
                if row.ip.lowercased().contains(trimmedQuery) { return true }
                if row.magicDNSName.lowercased().contains(trimmedQuery) { return true }
                if !row.pathBadge.label.isEmpty && row.pathBadge.label.lowercased().contains(trimmedQuery) { return true }
                if row.isExitNode && "exit".contains(trimmedQuery) { return true }
                return false
            }
        }

        let sortRows: (PeerRow, PeerRow) -> Bool = { lhs, rhs in
            let cmp = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
            if cmp != .orderedSame { return cmp == .orderedAscending }
            return lhs.id < rhs.id
        }

        let online = filtered.filter(\.isOnline).sorted(by: sortRows)
        let offline = filtered.filter { !$0.isOnline }.sorted(by: sortRows)

        var sections: [PeerSection] = []
        if !online.isEmpty {
            sections.append(PeerSection(id: "online", title: "Online", isOnline: true, peers: online))
        }
        if !offline.isEmpty {
            sections.append(PeerSection(id: "offline", title: "Offline", isOnline: false, peers: offline))
        }
        return sections
    }
}

/// Structured live bridge diagnostics for the Diagnostics view.
public struct BridgeMetrics: Equatable {
    public let backendState: String
    public let registered: Bool
    public let heapBytes: UInt64
    public let heapFormatted: String
    public let goroutines: Int
    public let rebinds: UInt64
    public let wakes: Int
    public let lastWakeGapText: String
    public let linkChanges: Int
    public let utunName: String
    public let defaultInterface: String
    public let controlLive: Bool
    public let fdScanText: String
    public let fdChanges: Int
    public let noPeerDropped: UInt64

    public init(status: NodeStatus) {
        let b = status.bridge ?? NodeStatus.Bridge()
        backendState = status.backendState
        registered = status.isRegistered
        heapBytes = b.heapBytes
        heapFormatted = BridgeMetrics.formatBytes(b.heapBytes)
        goroutines = b.goroutines
        rebinds = b.rebinds
        wakes = b.wakes
        lastWakeGapText = b.lastWakeGapMS.map { "\($0) ms" } ?? "none"
        linkChanges = b.linkChanges
        utunName = b.utunName.isEmpty ? "none" : b.utunName
        defaultInterface = b.defaultInterface.isEmpty ? "none" : b.defaultInterface
        controlLive = b.controlLive
        fdScanText = b.fdScanOK.map { $0 ? "ok" : "failed" } ?? "not run"
        fdChanges = b.fdChanges
        noPeerDropped = b.noPeerDropped
    }

    public static func formatBytes(_ bytes: UInt64) -> String {
        if bytes < 1024 {
            return "\(bytes) B"
        }
        let kb = Double(bytes) / 1024.0
        if kb < 1024.0 {
            return String(format: "%.1f KB", kb)
        }
        let mb = kb / 1024.0
        return String(format: "%.2f MB", mb)
    }
}

/// Pure-Swift foreground polling gate combining view visibility (`onAppear` /
/// `onDisappear`) and `scenePhase == .active`.
public struct PollGate: Equatable {
    public enum Transition: Equatable {
        case start
        case stop
        case unchanged
    }

    public private(set) var isVisible = false
    public private(set) var isSceneActive = true

    public init(isVisible: Bool = false, isSceneActive: Bool = true) {
        self.isVisible = isVisible
        self.isSceneActive = isSceneActive
    }

    public var shouldPoll: Bool { isVisible && isSceneActive }

    public mutating func setVisible(_ visible: Bool) -> Transition {
        let was = shouldPoll
        isVisible = visible
        return transition(from: was, to: shouldPoll)
    }

    public mutating func setSceneActive(_ active: Bool) -> Transition {
        let was = shouldPoll
        isSceneActive = active
        return transition(from: was, to: shouldPoll)
    }

    private func transition(from was: Bool, to now: Bool) -> Transition {
        if !was && now { return .start }
        if was && !now { return .stop }
        return .unchanged
    }
}
