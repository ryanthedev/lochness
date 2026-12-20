import Foundation
import LochnessC

/// The two system calls of the utun fd scan (a protocol, so tests fake it).
public protocol UtunSyscalls {
    /// fd's peer as (address family, sc_id), or nil when getpeername fails.
    func peerControl(fd: Int32) -> (family: UInt32, scID: UInt32)?
    /// The utun control's id looked up through fd (ioctl CTLIOCGINFO), or nil.
    func utunControlID(fd: Int32) -> UInt32?
}

/// Finds the utun fd the system opened for the extension, as
/// wireguard-apple's WireGuardAdapter.tunnelFileDescriptor: the first fd
/// in 0...1024 connected to a kernel control (AF_SYSTEM) whose id is the
/// utun control's. Unsupported by Apple, but what WireGuard and Tailscale
/// ship; if it ever finds nothing, startTunnel times out with that logged.
public struct UtunFinder {
    public static let maxFD: Int32 = 1024
    let sys: UtunSyscalls

    public init(sys: UtunSyscalls = SystemUtunSyscalls()) { self.sys = sys }

    public func find() -> Int32? {
        var ctlID: UInt32?
        for fd in 0...UtunFinder.maxFD {
            guard let peer = sys.peerControl(fd: fd), peer.family == UInt32(LC_AF_SYSTEM) else { continue }
            if ctlID == nil { ctlID = sys.utunControlID(fd: fd) }
            if let id = ctlID, peer.scID == id { return fd }
        }
        return nil
    }
}

/// The real calls, through LochnessC.
public struct SystemUtunSyscalls: UtunSyscalls {
    public init() {}
    public func peerControl(fd: Int32) -> (family: UInt32, scID: UInt32)? {
        var family: UInt32 = 0, id: UInt32 = 0
        return lc_peer_ctl(fd, &family, &id) == 0 ? (family, id) : nil
    }
    public func utunControlID(fd: Int32) -> UInt32? {
        var id: UInt32 = 0
        return lc_utun_ctl_id(fd, &id) == 0 ? id : nil
    }
}
