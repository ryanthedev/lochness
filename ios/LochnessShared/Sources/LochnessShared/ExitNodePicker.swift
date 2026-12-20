import Foundation

/// The exit-node picker's choices, without UI: None, then the peers of
/// the last status that offer an approved exit node (by name; "offline"
/// marked when not online: Go omits "online" when false), and the saved
/// choice when no such peer is listed now (it stays selected, so a
/// missing exit node is never dropped silently: the node fails closed
/// until it is back or the user picks None).
public enum ExitNodePicker {
    public struct Choice: Equatable, Hashable {
        /// The exit_node value ("" = none).
        public let value: String
        public let label: String
    }

    public static let none = Choice(value: "", label: "None")

    public static func choices(status: NodeStatus?, selected: String) -> [Choice] {
        // A choice is its value (the picker's tag): peers with no name are
        // left out (exit_node "" is None) and a repeated name is listed once.
        var seen: Set<String> = [""]
        let peers = (status?.peers ?? []).filter(\.offersExitNode).sorted { $0.name < $1.name }.filter { seen.insert($0.name).inserted }
        var out = [none] + peers.map { Choice(value: $0.name, label: $0.online != true ? "\($0.name) (offline)" : $0.name) }
        if !selected.isEmpty, !out.contains(where: { $0.value == selected }) {
            out.append(Choice(value: selected, label: "\(selected) (not offering an exit node now)"))
        }
        return out
    }
}
