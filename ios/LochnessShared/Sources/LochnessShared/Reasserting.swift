import Foundation

/// NETunnelProvider.reasserting while the node handles a real network change:
/// driven by Go's `bridge.link_seq` (incremented only when `pathmon.Update`
/// sees a different default interface or host address set) and cleared only
/// once `bridge.link_processed >= waitSeq` (so `control_live` is never stale
/// from before the Rebind) and the node is Running with a live control stream,
/// or after `maxDuration` if the control server is temporarily unreachable.
/// While the path is unsatisfied it stays on and nothing is polled.
public struct Reasserting: Equatable {
    public private(set) var on = false
    public private(set) var unsatisfied = false
    /// The link_seq that Go's watchLinks must finish processing before
    /// control_live is trusted to clear reasserting.
    public private(set) var waitSeq: UInt64 = 0
    private var lastSeq: UInt64 = 0
    private var baselineSeen = false

    public init() {}

    /// A path update was handed to Go (`lc_link_changed`), which now reports
    /// `linkSeq`. Returns the new flag when it changed, else nil.
    public mutating func pathChanged(_ status: PathSnapshot.Status, linkSeq: UInt64) -> Bool? {
        unsatisfied = status == .unsatisfied
        guard baselineSeen else {
            baselineSeen = true
            lastSeq = linkSeq
            if unsatisfied { return set(true) }
            return nil
        }
        let changed = linkSeq > lastSeq
        if changed {
            lastSeq = linkSeq
            waitSeq = linkSeq
        }
        guard unsatisfied || changed else { return nil }
        return set(true)
    }

    /// A status read on a later turn than the update. Clears reasserting only
    /// once Go has finished processing `waitSeq` and the control stream is live.
    public mutating func observed(_ s: NodeStatus) -> Bool? {
        guard on, !unsatisfied, let b = s.bridge else { return nil }
        guard b.linkProcessed >= waitSeq else { return nil }
        guard s.backendState == NodeStatus.running, b.controlLive else { return nil }
        return set(false)
    }

    /// Clears reasserting on a timeout while the path is satisfied (e.g., the
    /// control server is temporarily unreachable while peers still flow).
    public mutating func timedOut() -> Bool? {
        guard on, !unsatisfied else { return nil }
        return set(false)
    }

    /// Whether the driver should poll the status.
    public var wantsPoll: Bool { on && !unsatisfied }

    private mutating func set(_ v: Bool) -> Bool? {
        guard on != v else { return nil }
        on = v
        return v
    }
}

/// Drives Reasserting on the provider's queue: polls the status every
/// `interval` seconds while it wants a poll, applies each change through
/// `apply`, and logs it. A time cap (`maxDuration`) prevents a temporary
/// control-server outage from hiding the VPN badge indefinitely once Go has
/// finished processing the link change.
public final class ReassertDriver {
    public static let defaultInterval: TimeInterval = 0.5
    public static let defaultMaxDuration: TimeInterval = 15

    private var state = Reasserting()
    private var armed = false
    private var epoch = 0
    private var startedAt: TimeInterval?
    private var transitionStart: TimeInterval?
    private let scheduler: Scheduler
    private let interval: TimeInterval
    private let maxDuration: TimeInterval
    private let status: () -> NodeStatus?
    private let apply: (Bool) -> Void
    private let onTransition: ((Bool, Int64?, String) -> Void)?
    private let log: LogFunc

    public init(scheduler: Scheduler, interval: TimeInterval = ReassertDriver.defaultInterval,
                maxDuration: TimeInterval = ReassertDriver.defaultMaxDuration,
                status: @escaping () -> NodeStatus?,
                apply: @escaping (Bool) -> Void,
                onTransition: ((Bool, Int64?, String) -> Void)? = nil,
                log: @escaping LogFunc) {
        (self.scheduler, self.interval, self.maxDuration) = (scheduler, interval, maxDuration)
        (self.status, self.apply, self.onTransition, self.log) = (status, apply, onTransition, log)
    }

    public var isOn: Bool { state.on }

    /// A path update was handed to Go; `linkSeq` is Go's current `bridge.link_seq`.
    /// No-op updates (satisfied with unchanged `linkSeq`) neither set reasserting
    /// nor disturb an in-flight poll.
    public func pathChanged(_ s: PathSnapshot.Status, linkSeq: UInt64) {
        let wasOn = state.on
        let wasUnsatisfied = state.unsatisfied
        let prevWait = state.waitSeq
        if let v = state.pathChanged(s, linkSeq: linkSeq) {
            startedAt = v ? scheduler.now : nil
            change(v, "path \(s.rawValue)")
        }
        guard state.on else { return }
        if state.unsatisfied {
            epoch += 1
            armed = false
            return
        }
        // Only restart the poll schedule when reasserting just turned on, a
        // newer link change arrived, or the path just recovered from unsatisfied.
        if !wasOn || wasUnsatisfied || state.waitSeq != prevWait {
            if wasUnsatisfied { startedAt = scheduler.now }
            epoch += 1
            armed = false
            arm()
        }
    }

    public func cancel() {
        epoch += 1
        armed = false
        startedAt = nil
        if state.on { change(false, "tunnel stopping") }
        state = Reasserting()
    }

    private func arm() {
        guard state.wantsPoll, !armed else { return }
        armed = true
        let e = epoch
        scheduler.after(interval) { [weak self] in
            guard let self, self.epoch == e else { return }
            self.armed = false
            let s = self.status()
            if let s, s.backendState == NodeStatus.needsAuthKey || s.bridge?.startError != nil {
                self.startedAt = nil
                if let v = self.state.timedOut() {
                    self.change(v, "auth required or start error")
                }
                return
            }
            if let s, let v = self.state.observed(s) {
                self.startedAt = nil
                self.change(v, "control stream live")
                return
            }
            if let started = self.startedAt,
               self.scheduler.now - started >= self.maxDuration,
               (s?.bridge?.linkProcessed ?? 0) >= self.state.waitSeq,
               let v = self.state.timedOut() {
                self.startedAt = nil
                self.change(v, "timeout; control server unreachable")
                return
            }
            self.arm()
        }
    }

    private func change(_ v: Bool, _ why: String) {
        var durationMS: Int64?
        if v {
            transitionStart = scheduler.now
        } else if let start = transitionStart {
            durationMS = max(0, Int64((scheduler.now - start) * 1000))
            transitionStart = nil
        }
        log("reasserting \(v) (\(why))")
        apply(v)
        onTransition?(v, durationMS, why)
    }
}
