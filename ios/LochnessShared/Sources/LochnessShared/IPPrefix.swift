import Foundation

/// An IP prefix as Go's netip.Prefix prints it ("100.64.0.5/32",
/// "fd7a::5/128"), parsed with inet_pton.
public struct IPPrefix: Equatable, CustomStringConvertible {
    public let isIPv4: Bool
    /// The address as given, canonical (inet_ntop).
    public let address: String
    public let bits: Int

    public init(_ text: String) throws {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let bits = Int(parts[1]) else {
            throw LochnessError.malformed("prefix \(text.debugDescription) is not address/bits")
        }
        let addr = String(parts[0])
        if let raw = IPPrefix.pton(AF_INET, addr, size: 4) {
            guard (0...32).contains(bits) else { throw LochnessError.malformed("prefix \(text.debugDescription): bits outside 0...32") }
            (isIPv4, self.bits, bytes) = (true, bits, raw)
        } else if let raw = IPPrefix.pton(AF_INET6, addr, size: 16) {
            guard (0...128).contains(bits) else { throw LochnessError.malformed("prefix \(text.debugDescription): bits outside 0...128") }
            (isIPv4, self.bits, bytes) = (false, bits, raw)
        } else {
            throw LochnessError.malformed("prefix \(text.debugDescription): not an IP address")
        }
        address = IPPrefix.ntop(isIPv4 ? AF_INET : AF_INET6, bytes)
    }

    private let bytes: [UInt8]

    public var description: String { "\(address)/\(bits)" }

    /// The address with the host bits cleared (a route's destination).
    public var network: String {
        IPPrefix.ntop(isIPv4 ? AF_INET : AF_INET6, IPPrefix.mask(bits: bits, count: bytes.count).enumerated().map { bytes[$0.offset] & $0.element })
    }

    /// The IPv4 subnet mask in dotted form ("255.255.255.0").
    public var subnetMask: String {
        IPPrefix.ntop(AF_INET, IPPrefix.mask(bits: bits, count: 4))
    }

    private static func mask(bits: Int, count: Int) -> [UInt8] {
        (0..<count).map { i in
            let n = min(max(bits - i * 8, 0), 8)
            return n == 0 ? 0 : UInt8(truncatingIfNeeded: 0xff << (8 - n))
        }
    }

    private static func pton(_ family: Int32, _ text: String, size: Int) -> [UInt8]? {
        var buf = [UInt8](repeating: 0, count: size)
        return inet_pton(family, text, &buf) == 1 ? buf : nil
    }

    private static func ntop(_ family: Int32, _ bytes: [UInt8]) -> String {
        var out = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        _ = bytes.withUnsafeBufferPointer { inet_ntop(family, $0.baseAddress, &out, socklen_t(out.count)) }
        return String(cString: out)
    }
}
