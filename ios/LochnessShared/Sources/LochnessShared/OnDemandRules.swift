import Foundation

/// The app's "Connect on demand" choice (Phase 8; default off, a user
/// decision). It lives on the VPN configuration itself
/// (NETunnelProviderManager.onDemandRules and isOnDemandEnabled), not in
/// ProviderConfig.
public enum OnDemandMode: String, CaseIterable, Equatable {
    case off
    case wifiAndCellular
    case wifiOnly

    /// The app's label for the mode.
    public var label: String {
        switch self {
        case .off: return "Off"
        case .wifiAndCellular: return "Wi-Fi and cellular"
        case .wifiOnly: return "Wi-Fi only"
        }
    }
}

/// On-demand rules as plain values: the app maps each to an
/// NEOnDemandRuleConnect or NEOnDemandRuleDisconnect with its interface
/// type (`.cellular` exists only in the iOS SDK, so the mapping is not in
/// this macOS-tested package). The shapes follow wireguard-apple's
/// ActivateOnDemandOption (Sources/WireGuardApp/Tunnel/ActivateOnDemandOption.swift).
public enum OnDemandRules {
    public struct Rule: Equatable {
        public enum Action: Equatable { case connect, disconnect }
        public enum Interface: Equatable { case wifi, cellular }
        public var action: Action
        public var interface: Interface
        public init(_ action: Action, _ interface: Interface) { (self.action, self.interface) = (action, interface) }
    }

    /// The rule list for a mode; nil for off (no rules, on-demand disabled).
    /// Wi-Fi only also disconnects on cellular, so the tunnel the system
    /// started on Wi-Fi does not stay up on cellular.
    public static func rules(_ mode: OnDemandMode) -> [Rule]? {
        switch mode {
        case .off: return nil
        case .wifiAndCellular: return [Rule(.connect, .wifi), Rule(.connect, .cellular)]
        case .wifiOnly: return [Rule(.connect, .wifi), Rule(.disconnect, .cellular)]
        }
    }

    /// Whether a save of the VPN configuration enables on demand: only
    /// the save of a Connect with a mode other than Off. Every other save
    /// (Forget server) leaves it disabled, since an enabled rule would
    /// let iOS start the tunnel without the user.
    public static func enabled(_ mode: OnDemandMode, connecting: Bool) -> Bool {
        connecting && mode != .off
    }

    /// The mode a saved rule list stands for: the inverse of rules(_:).
    /// Rules this app did not write (or none) read as off.
    public static func mode(of rules: [Rule]?) -> OnDemandMode {
        OnDemandMode.allCases.first { $0 != .off && Self.rules($0) == rules } ?? .off
    }
}

/// The VPN configuration's on-demand switch as the app's Disconnect sees
/// it (NETunnelProviderManager in the app, a fake in tests).
public protocol OnDemandPreferences: AnyObject {
    var isOnDemandEnabled: Bool { get set }
    func savePreferences() async throws
}

public enum OnDemandSwitch {
    /// Before a manual Disconnect: switches on demand off and saves it, so
    /// iOS does not start the tunnel again. A failed save restores the
    /// in-memory value (so a retry saves again) and throws: the caller
    /// must not stop the tunnel then. Nothing to do when it is off.
    public static func offBeforeDisconnect(_ p: OnDemandPreferences) async throws {
        guard p.isOnDemandEnabled else { return }
        p.isOnDemandEnabled = false
        do {
            try await p.savePreferences()
        } catch {
            p.isOnDemandEnabled = true
            throw LochnessError.file("Could not switch Connect on demand off, so the tunnel stays on (iOS would start it again): \(error.localizedDescription)")
        }
    }
}
