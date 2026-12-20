import Foundation

/// The app screen's fields and its Forget server step, without UI.
public struct ConnectForm: Equatable {
    public var serverURL = ""
    /// Empty = trust on first use; filled = pinned (lochness up --server-key).
    public var serverKey = ""
    public var hostname = ""
    /// The exit node's name ("" = none), from ExitNodePicker.
    public var exitNode = ""
    public var acceptRoutes = false
    /// PEM CA certificates, "system", or empty (TLS CA).
    public var tlsCA = ""
    /// Written to the Keychain on Connect, then cleared from the screen.
    public var authKey = ""
    /// Re-authenticate's own pre-auth key (never prefilled, never read
    /// back; cleared once stored).
    public var reauthKey = ""

    public init(serverURL: String = "", serverKey: String = "", hostname: String = "", authKey: String = "") {
        (self.serverURL, self.serverKey, self.hostname, self.authKey) = (serverURL, serverKey, hostname, authKey)
    }

    /// The fields of a saved configuration (the auth key is never read back).
    public init(_ c: ProviderConfig) {
        self.init(serverURL: c.serverURL, serverKey: c.serverKey ?? "", hostname: c.hostname)
        (exitNode, acceptRoutes, tlsCA) = (c.exitNode, c.acceptRoutes, c.tlsCA ?? "")
    }

    /// The configuration to save; a malformed URL or server key is refused
    /// here, before anything is saved.
    public func config() throws -> ProviderConfig {
        try ProviderConfig(serverURL: serverURL, serverKey: serverKey, hostname: hostname, exitNode: exitNode, acceptRoutes: acceptRoutes,
                           tlsCA: tlsCA)
    }

    /// Whether a server URL has been configured.
    public var isConfigured: Bool { !ConnectForm.trimmed(serverURL).isEmpty }

    /// Whether Re-authenticate can run: a key is typed.
    public var canReauthenticate: Bool { !ConnectForm.trimmed(reauthKey).isEmpty }

    static func trimmed(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// Re-authenticate (a node whose key expired), first step: with a key
    /// typed and a well-formed form, the request to carry out once the
    /// tunnel is down (ReauthFlow); nil with no key. Nothing is written
    /// here, and the field keeps the key until the request is committed.
    public func reauthRequest() throws -> ReauthRequest? {
        let key = ConnectForm.trimmed(reauthKey)
        guard !key.isEmpty else { return nil }
        return ReauthRequest(key: key, config: try config())
    }

    /// The request was committed: the field is cleared (unless the user
    /// typed another key meanwhile). The Connect key field is left alone.
    public mutating func reauthCommitted(_ r: ReauthRequest) {
        if ConnectForm.trimmed(reauthKey) == r.key { reauthKey = "" }
    }

    /// Forget server, after the user confirmed and the tunnel is down: the
    /// field and the saved pin are cleared (else the old pin would go back
    /// into lc_start), last-status.json is removed and the forget-server
    /// marker written, so the next Connect trusts on first use and
    /// registers again. Returns the configuration to save (nil if none was).
    public mutating func forget(saved: ProviderConfig?, files: ContainerFiles) throws -> ProviderConfig? {
        serverKey = ""
        var c = saved
        c?.serverKey = nil
        try files.removeLastStatus()
        try files.requestForget()
        return c
    }
}

/// A Re-authenticate request: the typed key and the configuration it
/// connects with. Its description never shows the key.
public struct ReauthRequest: Equatable, CustomStringConvertible {
    let key: String
    public let config: ProviderConfig

    public var description: String { "ReauthRequest(server \(config.serverURL), key redacted)" }

    /// Stores the key in lochness.authkey (replace), then writes the
    /// force-reauth marker; returns the marker's token. Run only once the
    /// tunnel is down (ReauthFlow), so no start of the old tunnel can see
    /// either.
    public func commit(store: KeychainStore, files: ContainerFiles) throws -> String {
        try store.replace(KeychainStore.authKeyItem, Data(key.utf8))
        return try files.requestReauth()
    }
}

/// The VPN status as Re-authenticate needs it.
public enum VPNPhase: Equatable {
    /// disconnected or invalid: a start may begin.
    case off
    /// disconnecting: wait for off.
    case stopping
    /// connected, connecting or reasserting.
    case on
}

/// What the app does next for Re-authenticate.
public enum ReauthAction: Equatable {
    case none
    /// Stop the tunnel (as Disconnect), then report disconnected(ok:).
    case disconnect
    /// Commit the request (key, then marker) and connect with its config.
    case commitAndConnect(ReauthRequest)
    /// Show this; nothing was written.
    case failed(String)
}

/// Re-authenticate's order of steps: stop a tunnel that is on, wait until
/// the VPN is fully off, and only then write the key and the marker and
/// connect. Nothing is written before the tunnel is down, so the outgoing
/// tunnel can neither delete the new key nor consume the new marker, and
/// a refused stop leaves nothing behind (the key stays in the field).
/// Status events while the stop itself is in flight are ignored (the
/// result reports the phase then); a wait longer than waitLimit, a user's
/// Connect/Disconnect or Forget (cancel) drops the request.
public final class ReauthFlow {
    public static let waitLimit: TimeInterval = 60
    static let stopFailed = "Re-authenticate: the tunnel could not be stopped; nothing was changed"
    static let timedOut = "Re-authenticate: the tunnel did not stop within 60 s; nothing was changed, try again"

    private enum State {
        case idle
        case disconnecting(ReauthRequest)
        case waitingDown(ReauthRequest, since: TimeInterval)
    }

    private var state = State.idle

    public init() {}

    public var isBusy: Bool {
        if case .idle = state { return false }
        return true
    }

    /// The user tapped Re-authenticate. A tap while one is in progress
    /// replaces its request.
    public func tap(_ r: ReauthRequest, phase: VPNPhase, now: TimeInterval) -> ReauthAction {
        switch state {
        case .disconnecting:
            state = .disconnecting(r)
            return .none
        case .waitingDown(_, let since):
            state = .waitingDown(r, since: since)
            return .none
        case .idle:
            break
        }
        switch phase {
        case .off:
            return .commitAndConnect(r)
        case .stopping:
            state = .waitingDown(r, since: now)
            return .none
        case .on:
            state = .disconnecting(r)
            return .disconnect
        }
    }

    /// The disconnect asked for by .disconnect returned; phase is the VPN's
    /// phase now.
    public func disconnected(ok: Bool, phase: VPNPhase, now: TimeInterval) -> ReauthAction {
        guard case .disconnecting(let r) = state else { return .none }
        guard ok else {
            state = .idle
            return .failed(ReauthFlow.stopFailed)
        }
        if phase == .off {
            state = .idle
            return .commitAndConnect(r)
        }
        state = .waitingDown(r, since: now)
        return .none
    }

    /// A VPN status change (or the app coming to the foreground).
    public func vpnChanged(phase: VPNPhase, now: TimeInterval) -> ReauthAction {
        guard case .waitingDown(let r, let since) = state else { return .none }
        if now - since > ReauthFlow.waitLimit {
            state = .idle
            return .failed(ReauthFlow.timedOut)
        }
        guard phase == .off else { return .none }
        state = .idle
        return .commitAndConnect(r)
    }

    public func cancel() { state = .idle }
}
