import Foundation

/// The Go node as the provider sees it: lc_start, lc_status, lc_stop.
public protocol NodeEngine: AnyObject {
    /// A handle > 0, or a negative LC_E* code.
    func start(configJSON: Data) -> Int32
    /// lc_status's JSON, or nil for a bad handle.
    func status(_ h: Int32) -> Data?
    func stop(_ h: Int32)
}

/// lc_* return codes (lochness_types.h) as readable text.
public enum LCCode {
    public static func text(_ code: Int32) -> String {
        switch code {
        case -1: return "invalid argument or config (LC_EINVAL)"
        case -2: return "unknown or stopped handle (LC_ENOHANDLE)"
        case -3: return "not valid in this state (LC_ESTATE)"
        case -4: return "callbacks not registered (LC_ENOCALLBACKS)"
        case -5: return "internal error (LC_EINTERNAL)"
        default: return "error \(code)"
        }
    }
}

/// What a status means for a start in progress.
public enum StartDecision: Equatable {
    /// Not there yet: poll again.
    case wait
    /// The tunnel is up: the utun is attached and the settings applied (or
    /// unconfirmed, which is logged as a warning).
    case ready(unconfirmed: Bool)
    /// A terminal outcome or the timeout: fail startTunnel with this text.
    case fail(String)

    /// The rule: ready on tun_attached with settings_applied or
    /// settings_unconfirmed; fail on bridge.start_error, NeedsAuthKey, or
    /// once `timedOut`. A key-change warning is not terminal (the core keeps
    /// retrying the pinned key), so it fails only through the timeout, with
    /// the warning texts (and the offered key) as the error.
    public static func of(_ s: NodeStatus, timedOut: Bool, timeout: TimeInterval) -> StartDecision {
        let b = s.bridge ?? NodeStatus.Bridge()
        if b.tunAttached && (b.settingsApplied || b.settingsUnconfirmed) {
            return .ready(unconfirmed: !b.settingsApplied)
        }
        if b.startError != nil || s.backendState == NodeStatus.needsAuthKey {
            return .fail(StatusModel.warning(for: s) ?? "The node needs a pre-auth key")
        }
        if timedOut {
            var why = "The tunnel did not come up within \(Int(timeout)) s (state \(s.backendState))"
            if let w = StatusModel.warning(for: s) {
                why += ":\n" + w
            } else if let e = s.lastError, !e.isEmpty {
                why += ": " + e
            }
            if b.fdScanOK == false { why += "\n" + Diagnostics.fdScanHint }
            return .fail(why)
        }
        return .wait
    }
}

/// startTunnel's sequence, pure behind NodeEngine, ContainerFiles and a
/// Scheduler: lc_start, then poll lc_status until StartDecision is not
/// .wait. On the way it consumes the forget marker once forget_done is
/// true, and, for a start that sent force_reauth, the force-reauth marker
/// once a status shows the rotation's outcome (ReauthOutcome); every
/// polled status goes to the AuthKeyDrop. On ready it removes last-status.json; on failure it first writes
/// last-status.json (the app cannot ask a stopped extension), then
/// lc_stop, then completes with the error.
public final class TunnelStarter {
    public static let timeout: TimeInterval = 30
    public static let pollInterval: TimeInterval = 0.25
    /// How often, after ready, the starter still reads the status while
    /// the rotation's outcome or the pre-auth key's drop is open (watch).
    public static let watchInterval: TimeInterval = 1

    public struct Outcome {
        public var handle: Int32
        public var unconfirmed: Bool
        public var status: NodeStatus
    }

    private let engine: NodeEngine
    private let files: ContainerFiles
    private let scheduler: Scheduler
    private let log: LogFunc
    private let cancelled = Once()
    private var reauthToken: String?
    private var authKey: AuthKeyDrop?

    public init(engine: NodeEngine, files: ContainerFiles, scheduler: Scheduler, log: @escaping LogFunc) {
        (self.engine, self.files, self.scheduler, self.log) = (engine, files, scheduler, log)
    }

    /// Ends a start (stopTunnel, or a new startTunnel): before ready, the
    /// next poll completes with a cancelled error and writes no
    /// last-status.json (nothing failed; the caller stops the handle);
    /// after ready, it ends the post-ready watch (no further lc_status
    /// read is scheduled). Calling it again does nothing.
    public func cancel() { _ = cancelled.take() }

    private var isCancelled: Bool { !cancelled.peek() }

    /// Starts the node; completion runs once, on the scheduler.
    /// reauthToken: configJSON carries force_reauth, built from the marker
    /// holding this token; only such a start consumes the marker, and only
    /// while it still holds that token.
    public func start(configJSON: Data, reauthToken: String? = nil, authKey: AuthKeyDrop? = nil,
                      completion: @escaping (Result<Outcome, LochnessError>) -> Void) {
        (self.reauthToken, self.authKey) = (reauthToken, authKey)
        let h = engine.start(configJSON: configJSON)
        guard h > 0 else {
            let why = "lc_start failed: \(LCCode.text(h))"
            log(why)
            fail(why, statusJSON: nil, handle: nil, completion)
            return
        }
        let deadline = scheduler.now + TunnelStarter.timeout
        poll(h, deadline: deadline, completion)
    }

    private func poll(_ h: Int32, deadline: TimeInterval, _ completion: @escaping (Result<Outcome, LochnessError>) -> Void) {
        if isCancelled {
            log("start of tunnel \(h) cancelled")
            completion(.failure(.start("The tunnel was stopped while starting")))
            return
        }
        guard let js = engine.status(h) else {
            fail("lc_status returned nothing for tunnel \(h)", statusJSON: nil, handle: h, completion)
            return
        }
        let s: NodeStatus
        do {
            s = try NodeStatus.decode(js)
        } catch {
            fail("lc_status: \(error.localizedDescription)", statusJSON: nil, handle: h, completion)
            return
        }
        consumeForget(s)
        authKey?.note(s)
        let decision = StartDecision.of(s, timedOut: scheduler.now >= deadline, timeout: TunnelStarter.timeout)
        consumeReauth(s)
        // The evidence of a device run (docs/ios.md); lc_status never
        // carries a secret. On ready the provider logs the diagnostics line.
        if decision != .wait { log("lc_status: " + String(decoding: js, as: UTF8.self)) }
        switch decision {
        case .wait:
            scheduler.after(TunnelStarter.pollInterval) { [self] in poll(h, deadline: deadline, completion) }
        case .ready(let unconfirmed):
            if unconfirmed { log("warning: the tunnel settings are unconfirmed (setTunnelNetworkSettings did not complete); Go keeps retrying them") }
            do {
                try files.removeLastStatus()
            } catch {
                log(error.localizedDescription)
            }
            completion(.success(Outcome(handle: h, unconfirmed: unconfirmed, status: s)))
            watch(h)
        case .fail(let why):
            log(Diagnostics.line(for: s))
            log("start failed: \(why)")
            fail(why, statusJSON: js, handle: h, completion)
        }
    }

    private func consumeForget(_ s: NodeStatus) {
        do {
            if try files.consumeForget(forgetDone: s.bridge?.forgetDone ?? false) {
                log("forget-server done; marker removed")
            }
        } catch {
            log(error.localizedDescription)
        }
    }

    /// After ready, while this start's rotation outcome or pre-auth key
    /// drop is still open: the tunnel can be up before control answers
    /// (with an exit node stored, Go applies its routes and DNS first, to
    /// fail closed), so the status is read every watchInterval until both
    /// are settled, the start is cancelled (stopTunnel, a new start), the
    /// node is NeedsAuthKey or has a start error (terminal), or lc_status
    /// returns nothing (the handle is gone). A rotation granted
    /// later is still seen, so the next start does not rotate again.
    private func watch(_ h: Int32) {
        guard !isCancelled, reauthToken != nil || authKey?.stored == true else { return }
        scheduler.after(TunnelStarter.watchInterval) { [weak self] in
            guard let self, !self.isCancelled else { return }
            guard let js = self.engine.status(h) else {
                self.log("lc_status returned nothing for tunnel \(h) after it came up: the open force-reauth outcome or key drop is left to the next start")
                return
            }
            do {
                let s = try NodeStatus.decode(js)
                self.authKey?.note(s)
                self.consumeReauth(s)
                // NeedsAuthKey or a start error is terminal for this handle:
                // no registration (so no key drop) can follow.
                guard s.backendState != NodeStatus.needsAuthKey, s.bridge?.startError == nil else { return }
                self.watch(h)
            } catch {
                self.log("lc_status after the tunnel came up: \(error.localizedDescription); the open force-reauth outcome or key drop is left to the next start")
            }
        }
    }

    /// The force-reauth marker goes once this start (which sent
    /// force_reauth) has the rotation's outcome: granted (Running: the
    /// tunnel being up is not enough, since with an exit node stored Go
    /// applies settings before control is reached) or refused
    /// (NeedsAuthKey, terminal, or a needs_auth_key start error). A start
    /// that ends otherwise (timeout, another start error, cancelled, no
    /// status) keeps it, so the next start retries.
    private func consumeReauth(_ s: NodeStatus) {
        guard let token = reauthToken else { return }
        let granted = s.backendState == NodeStatus.running
        // A refusal before the control loop (no auth key) is a
        // needs_auth_key start error; Go shows the NeedsAuthKey state with
        // it since task 79, but the start error alone is enough.
        let refused = s.backendState == NodeStatus.needsAuthKey || s.bridge?.startError?.kind == "needs_auth_key"
        guard granted || refused else { return }
        do {
            let removed = try files.consumeReauth(token: token)
            reauthToken = nil  // only once done: a failed remove is retried at the next poll
            log(removed ? "force-reauth \(granted ? "granted" : "refused (NeedsAuthKey)"); marker removed"
                        : "force-reauth \(granted ? "granted" : "refused (NeedsAuthKey)"); the marker is a newer request, kept")
        } catch {
            log(error.localizedDescription)
        }
    }

    /// last-status.json first, then lc_stop, then the completion. A failed
    /// write is logged; the error still reaches the app through
    /// fetchLastDisconnectError.
    private func fail(_ why: String, statusJSON: Data?, handle: Int32?, _ completion: (Result<Outcome, LochnessError>) -> Void) {
        do {
            try files.writeLastStatus(error: why, statusJSON: statusJSON)
        } catch {
            log(error.localizedDescription)
        }
        if let handle { engine.stop(handle) }
        completion(.failure(.start(why)))
    }
}
