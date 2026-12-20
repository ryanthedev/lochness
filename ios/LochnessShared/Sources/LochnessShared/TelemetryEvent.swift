import Darwin
import Foundation

/// Reads the process's real physical memory footprint (`task_vm_info.phys_footprint`)
/// from Mach. Works on both iOS (Packet Tunnel Extension) and macOS (SwiftPM tests).
public enum MachFootprint {
    public static func bytes() -> Int64? {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let kr = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        guard kr == KERN_SUCCESS else { return nil }
        return Int64(info.phys_footprint)
    }
}

/// Human-readable names for `NEProviderStopReason` raw values (kept in
/// LochnessShared so they are testable without linking NetworkExtension).
public enum StopReasonName {
    public static func name(for rawValue: Int) -> String {
        switch rawValue {
        case 0: return "none"
        case 1: return "userInitiated"
        case 2: return "providerFailed"
        case 3: return "noNetworkAvailable"
        case 4: return "unrecoverableNetworkChange"
        case 5: return "providerDisabled"
        case 6: return "authenticationCanceled"
        case 7: return "configurationFailed"
        case 8: return "idleTimeout"
        case 9: return "configurationDisabled"
        case 10: return "configurationRemoved"
        case 11: return "superceded"
        case 12: return "userLogout"
        case 13: return "userSwitch"
        case 14: return "connectionFailed"
        case 15: return "sleep"
        case 16: return "appUpdate"
        case 17: return "internalError"
        default: return "unknown(\(rawValue))"
        }
    }
}

/// Strict JSON payload for `lc_emit_event(h, event_json)`.
public struct TelemetryEventPayload: Codable, Equatable {
    public var v: Int
    public var kind: String
    public var interface: String?
    public var detail: String?
    public var metrics: [String: Int64]?

    public init(kind: String, interface: String? = nil, detail: String? = nil, metrics: [String: Int64]? = nil) {
        self.v = 1
        self.kind = kind
        self.interface = interface
        self.detail = detail
        self.metrics = metrics
    }

    public func encodeJSON() -> Data? {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return try? enc.encode(self)
    }

    public static func reasserting(on: Bool, durationMS: Int64?, reason: String,
                                   interface: String? = nil, physFootprintBytes: Int64? = nil) -> TelemetryEventPayload {
        var m: [String: Int64] = ["reasserting": on ? 1 : 0]
        if !on, let durationMS {
            m["duration_ms"] = max(0, durationMS)
        }
        if let fp = physFootprintBytes, fp > 0 {
            m["phys_footprint_bytes"] = fp
        }
        return TelemetryEventPayload(kind: "reasserting", interface: nonEmpty(interface), detail: reason, metrics: m)
    }

    public static func stopTunnel(reasonCode: Int, physFootprintBytes: Int64? = nil) -> TelemetryEventPayload {
        var m: [String: Int64] = ["stop_reason": Int64(reasonCode)]
        if let fp = physFootprintBytes, fp > 0 {
            m["phys_footprint_bytes"] = fp
        }
        return TelemetryEventPayload(kind: "stop_tunnel", detail: StopReasonName.name(for: reasonCode), metrics: m)
    }

    public static func footprint(bytes: Int64, interface: String? = nil, detail: String? = nil) -> TelemetryEventPayload {
        TelemetryEventPayload(kind: "footprint", interface: nonEmpty(interface), detail: detail,
                              metrics: ["phys_footprint_bytes": bytes])
    }

    private static func nonEmpty(_ s: String?) -> String? {
        guard let s, !s.isEmpty else { return nil }
        return s
    }
}

/// Rate-limits periodic telemetry events (such as `wake` Mach footprint
/// snapshots) to at most once per `interval`.
public struct EventRateLimiter {
    public let interval: TimeInterval
    private var lastEmitted: Date?

    public init(interval: TimeInterval = 60) {
        self.interval = interval
    }

    /// Returns `true` and records `now` if no emission occurred within
    /// `interval` (or if the clock moved backward); otherwise returns `false`.
    public mutating func shouldEmit(at now: Date = Date()) -> Bool {
        if let last = lastEmitted {
            let elapsed = now.timeIntervalSince(last)
            if elapsed >= 0 && elapsed < interval {
                return false
            }
        }
        lastEmitted = now
        return true
    }
}
