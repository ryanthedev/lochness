import NetworkExtension

extension VPNPhase {
    /// The phase of a system VPN status.
    public init(_ s: NEVPNStatus) {
        switch s {
        case .connected, .connecting, .reasserting: self = .on
        case .disconnecting: self = .stopping
        case .disconnected, .invalid: self = .off
        @unknown default: self = .stopping  // unknown: wait rather than start on top of it
        }
    }
}
