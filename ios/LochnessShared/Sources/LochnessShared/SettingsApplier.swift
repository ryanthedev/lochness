import Foundation
import NetworkExtension

/// The provider's side of setTunnelNetworkSettings (a protocol, so tests
/// use a fake). The completion may never come.
public protocol SettingsTarget: AnyObject {
    func setTunnelNetworkSettings(_ settings: NEPacketTunnelNetworkSettings?, completion: @escaping (Error?) -> Void)
}

/// One answer to an apply_settings request: lc_settings_done(h, reqID, fd, err).
public struct SettingsAnswer: Equatable {
    public var handle: Int32
    public var reqID: Int64
    /// The utun fd, or -1 when the scan found none.
    public var fd: Int32
    /// nil = applied; "unconfirmed" = no completion in time; else the failure.
    public var error: String?

    public init(handle: Int32 = 0, reqID: Int64, fd: Int32, error: String?) {
        (self.handle, self.reqID, self.fd, self.error) = (handle, reqID, fd, error)
    }
}

/// Answers each apply_settings request exactly once: on the
/// setTunnelNetworkSettings completion (fd from the scan, or the error's
/// text) or, when no completion comes within `timeout` (wireguard-apple's
/// 5 s, shorter than Go's 10 s ApplyTimeout), with the scan's fd and
/// "unconfirmed". A completion after that answer is logged and dropped.
/// The target is held weakly (the provider owns its applier, so a strong
/// reference would be a cycle); with the target gone, a request is
/// answered at once with `targetGone`.
public final class SettingsApplier {
    public static let defaultTimeout: TimeInterval = 5
    public static let unconfirmed = "unconfirmed"
    public static let targetGone = "the packet tunnel provider is gone"

    private weak var target: SettingsTarget?
    private let scheduler: Scheduler
    private let findFD: () -> Int32?
    private let answer: (SettingsAnswer) -> Void
    private let log: LogFunc
    private let timeout: TimeInterval

    public init(target: SettingsTarget, scheduler: Scheduler, timeout: TimeInterval = SettingsApplier.defaultTimeout,
                findFD: @escaping () -> Int32?, answer: @escaping (SettingsAnswer) -> Void, log: @escaping LogFunc) {
        (self.target, self.scheduler, self.timeout) = (target, scheduler, timeout)
        (self.findFD, self.answer, self.log) = (findFD, answer, log)
    }

    /// Applies one request's settings JSON (already copied out of Go's
    /// buffer). A JSON that cannot be read is answered at once with its error.
    public func apply(reqID: Int64, settingsJSON: Data, handle: Int32 = 0) {
        let ns: NEPacketTunnelNetworkSettings?
        do {
            ns = try TunnelSettings.decode(settingsJSON, log: log).networkSettings(log: log)
        } catch {
            log("apply_settings \(reqID): \(error.localizedDescription)")
            answer(SettingsAnswer(handle: handle, reqID: reqID, fd: -1, error: error.localizedDescription))
            return
        }
        guard let target else {
            log("apply_settings \(reqID): \(SettingsApplier.targetGone); answering failed")
            answer(SettingsAnswer(handle: handle, reqID: reqID, fd: -1, error: SettingsApplier.targetGone))
            return
        }
        let once = Once()
        scheduler.after(timeout) { [self] in
            guard once.take() else { return }
            let fd = findFD() ?? -1
            log("apply_settings \(reqID): setTunnelNetworkSettings did not complete in \(Int(timeout)) s; answering unconfirmed with fd \(fd)")
            answer(SettingsAnswer(handle: handle, reqID: reqID, fd: fd, error: SettingsApplier.unconfirmed))
        }
        target.setTunnelNetworkSettings(ns) { [self] error in
            guard once.take() else {
                log("apply_settings \(reqID): late setTunnelNetworkSettings completion dropped (\(error.map { $0.localizedDescription } ?? "no error"))")
                return
            }
            if let error {
                log("apply_settings \(reqID): setTunnelNetworkSettings failed: \(error.localizedDescription)")
                answer(SettingsAnswer(handle: handle, reqID: reqID, fd: -1, error: error.localizedDescription))
                return
            }
            let fd = findFD()
            if fd == nil { log("apply_settings \(reqID): settings applied but no utun fd found") }
            answer(SettingsAnswer(handle: handle, reqID: reqID, fd: fd ?? -1, error: nil))
        }
    }
}

/// Where the provider sends one apply_settings request.
public enum SettingsRoute: Equatable {
    /// To the live tunnel's SettingsApplier.
    case apply
    /// Answered failed at once with this text (lc_settings_done refuses a
    /// stopped handle with a logged code, which is harmless: handles are
    /// never reused).
    case refuse(String)

    public static let stopped = "the tunnel is stopped"
    public static let noApplier = "the tunnel is not starting"

    /// A request for any handle but the live one (a stopped or replaced
    /// tunnel, or one arriving after stopTunnel) is refused without
    /// touching the system's settings; so is one with no applier.
    public static func of(handle: Int32, live: Int32, hasApplier: Bool) -> SettingsRoute {
        guard handle > 0, handle == live else { return .refuse(stopped) }
        return hasApplier ? .apply : .refuse(noApplier)
    }
}

/// A flag that can be taken once, from any thread.
final class Once {
    private let lock = NSLock()
    private var taken = false
    func take() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if taken { return false }
        taken = true
        return true
    }
    /// Whether the flag is still there to take.
    func peek() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return !taken
    }
}
