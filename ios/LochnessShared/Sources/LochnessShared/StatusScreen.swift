import Foundation

/// The app screen's status lines, and which async answers may still change
/// them. Every question the app asks (a status message to the extension,
/// the system's last disconnect error) carries the `epoch` it was asked
/// under; an answer from an older epoch is dropped. The epoch moves when
/// the VPN goes on or off and on Forget server, not on each poll, so a
/// slow reply to a poll still lands.
///
/// After Forget server the screen keeps its "forgotten" line until the
/// VPN next goes on: the old disconnect error and "Disconnected" are not
/// brought back, and replies from the tunnel being torn down are ignored.
public struct StatusScreen: Equatable {
    public static let disconnectedSummary = "Disconnected"
    public static let forgottenSummary = "Server forgotten: connect to register again"

    public private(set) var summary = StatusScreen.disconnectedSummary
    public private(set) var warning: String?
    public private(set) var peers: [String] = []
    /// The device bring-up diagnostics line (Diagnostics), from the last
    /// status shown: connected, or a failed start's last-status.json.
    public private(set) var diagnostics: String?
    public private(set) var epoch = 0
    /// The last status shown (for the exit-node picker); nil disconnected.
    public private(set) var last: NodeStatus?
    /// The last status available for diagnostics and warning classification:
    /// either the live connected status or a failed start's last-status.json.
    public private(set) var statusSnapshot: NodeStatus?
    /// Whether the server was just forgotten and the user has not reconnected yet.
    public var isForgotten: Bool { forgotten }
    private var on = false
    private var forgotten = false

    public init() {}

    /// The VPN status changed. A flip between on and off starts a new
    /// epoch; going on ends the forgotten state (however it was connected).
    public mutating func vpnChanged(isOn: Bool) {
        guard isOn != on else { return }
        on = isOn
        epoch += 1
        if isOn { forgotten = false }
    }

    /// Forget server ran: a new epoch, and the forgotten line.
    public mutating func forgot() {
        epoch += 1
        forgotten = true
        summary = StatusScreen.forgottenSummary
        warning = nil
        peers = []
        diagnostics = nil
        last = nil
        statusSnapshot = nil
    }

    /// The extension's reply to a status message asked under `asked`.
    public mutating func reply(_ r: AppMessage.Reply, asked: Int) {
        guard asked == epoch, !forgotten else { return }
        switch r {
        case .status(let s):
            summary = StatusModel.summary(for: s)
            warning = StatusModel.warning(for: s)
            peers = StatusModel.peerLines(for: s)
            diagnostics = Diagnostics.line(for: s)
            last = s
            statusSnapshot = s
        case .error(let e):
            summary = e
            peers = []
            diagnostics = nil
            statusSnapshot = nil
        }
    }

    /// Disconnected, with a failed start's hand-off (last-status.json) if
    /// any. Returns whether to ask the system for its last disconnect error
    /// (only with no hand-off, and never while forgotten).
    public mutating func disconnected(last: ContainerFiles.LastStatus?) -> Bool {
        peers = []
        self.last = nil
        if forgotten { return false }
        summary = StatusScreen.disconnectedSummary
        diagnostics = last?.status.map(Diagnostics.line(for:))
        statusSnapshot = last?.status
        if let last {
            warning = StatusModel.warning(for: last)
            return false
        }
        return true
    }

    /// The exit-node picker's choices for the saved or typed selection.
    public func exitChoices(selected: String) -> [ExitNodePicker.Choice] {
        ExitNodePicker.choices(status: last, selected: selected)
    }

    /// The system's last disconnect error, asked under `asked`.
    public mutating func lastDisconnectError(_ text: String?, asked: Int) {
        guard asked == epoch, !forgotten else { return }
        warning = text
    }
}
