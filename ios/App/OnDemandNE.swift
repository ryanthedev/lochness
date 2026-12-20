import LochnessShared
import NetworkExtension

/// OnDemandRules' plain values as NetworkExtension rules and back (the
/// mapping needs the iOS SDK: `.cellular` is not in the macOS one).
enum OnDemandNE {
    static func rules(_ values: [OnDemandRules.Rule]?) -> [NEOnDemandRule]? {
        values?.map { v in
            let r: NEOnDemandRule = v.action == .connect ? NEOnDemandRuleConnect() : NEOnDemandRuleDisconnect()
            r.interfaceTypeMatch = v.interface == .wifi ? .wiFi : .cellular
            return r
        }
    }

    /// A rule this app does not write (another action or interface)
    /// makes the whole list read as off (OnDemandRules.mode).
    static func mode(of rules: [NEOnDemandRule]?) -> OnDemandMode {
        guard let rules else { return .off }
        var values: [OnDemandRules.Rule] = []
        for r in rules {
            let action: OnDemandRules.Rule.Action
            switch r.action {
            case .connect: action = .connect
            case .disconnect: action = .disconnect
            default: return .off
            }
            switch r.interfaceTypeMatch {
            case .wiFi: values.append(.init(action, .wifi))
            case .cellular: values.append(.init(action, .cellular))
            default: return .off
            }
        }
        return OnDemandRules.mode(of: values)
    }
}
