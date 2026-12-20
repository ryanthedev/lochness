import Foundation

/// Runs work after a delay; tests use a fake that advances by hand.
public protocol Scheduler: AnyObject {
    func after(_ seconds: TimeInterval, _ work: @escaping () -> Void)
    /// Seconds on a monotonic clock.
    var now: TimeInterval { get }
}

/// A Scheduler on a dispatch queue.
public final class QueueScheduler: Scheduler {
    private let queue: DispatchQueue
    public init(queue: DispatchQueue) { self.queue = queue }
    public func after(_ seconds: TimeInterval, _ work: @escaping () -> Void) {
        queue.asyncAfter(deadline: .now() + seconds, execute: work)
    }
    public var now: TimeInterval { TimeInterval(DispatchTime.now().uptimeNanoseconds) / 1e9 }
}
