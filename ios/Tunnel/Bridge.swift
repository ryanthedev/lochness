import Foundation
import LochnessKit
import LochnessShared
import os

/// The process-lifetime target of the Go callbacks. Its pointer is the
/// callbacks' ctx (Unmanaged.passRetained, never released): the callback
/// set cannot be cleared, so a late Go callback after stopTunnel must find
/// a live object; it reaches the provider only through a weak reference.
final class BridgeHub {
    static let shared = BridgeHub()

    let logger = Logger(subsystem: Bundle.main.bundleIdentifier ?? "lochness.tunnel", category: "tunnel")
    private let lock = NSLock()
    private weak var provider: PacketTunnelProvider?
    private var store: KeychainStore?
    private var debugLog: DebugLog?
    private var registered = false

    /// Attaches the persistent App Group ring-buffer log (tunnel.log).
    func attachLog(dir: URL) {
        lock.lock()
        if debugLog == nil { debugLog = DebugLog(dir: dir) }
        lock.unlock()
    }

    /// Logs a Swift line. Lines never carry secrets, so they are public
    /// (else the device log shows <private>).
    func log(_ s: String) {
        logger.log("\(s, privacy: .public)")
        currentLog?.append(s)
    }

    fileprivate var currentLog: DebugLog? {
        lock.lock(); defer { lock.unlock() }
        return debugLog
    }

    /// Points the callbacks at provider and its Keychain store, and
    /// registers them with Go once per process.
    func attach(_ p: PacketTunnelProvider, store s: KeychainStore) throws {
        lock.lock(); defer { lock.unlock() }
        (provider, store) = (p, s)
        if registered { return }
        // The framework's lc_callbacks layout must be the one this header
        // describes (LC_ABI_VERSION 2 added secret_replace and secret_delete).
        guard lc_abi_version() == LC_ABI_VERSION else {
            throw LochnessError.start("LochnessKit ABI \(lc_abi_version()), the app was built for \(LC_ABI_VERSION)")
        }
        var cb = lc_callbacks(log: goLog, apply_settings: goApplySettings, secret_get: goSecretGet, secret_put: goSecretPut,
                              secret_replace: goSecretReplace, secret_delete: goSecretDelete)
        let ctx = Unmanaged.passRetained(self).toOpaque()
        let rc = lc_set_callbacks(&cb, ctx)
        guard rc == 0 else { throw LochnessError.start("lc_set_callbacks failed: \(LCCode.text(rc))") }
        registered = true
    }

    fileprivate var current: (PacketTunnelProvider?, KeychainStore?) {
        lock.lock(); defer { lock.unlock() }
        return (provider, store)
    }

    fileprivate static func from(_ ctx: UnsafeMutableRawPointer?) -> BridgeHub? {
        ctx.map { Unmanaged<BridgeHub>.fromOpaque($0).takeUnretainedValue() }
    }
}

// MARK: C callbacks (any thread; strings valid only during the call)

private func goLog(_ ctx: UnsafeMutableRawPointer?, _ level: Int32, _ msg: UnsafePointer<CChar>?) {
    guard let hub = BridgeHub.from(ctx), let msg else { return }
    let s = String(cString: msg)
    switch level {
    case LC_LOG_ERROR: hub.logger.error("\(s, privacy: .public)")
    case LC_LOG_DEBUG: hub.logger.debug("\(s, privacy: .public)")
    default: hub.logger.log("\(s, privacy: .public)")
    }
    if level != LC_LOG_DEBUG { hub.currentLog?.append(s) }
}

private func goApplySettings(_ ctx: UnsafeMutableRawPointer?, _ h: Int32, _ reqID: Int64, _ js: UnsafePointer<CChar>?) {
    guard let hub = BridgeHub.from(ctx) else { return }
    let data = js.map { Data(bytes: $0, count: strlen($0)) } ?? Data()  // copied before the hop
    guard let provider = hub.current.0 else {
        hub.log("apply_settings \(reqID) for tunnel \(h) with no provider; answering failed")
        DispatchQueue.global().async { answerSettings(hub, SettingsAnswer(handle: h, reqID: reqID, fd: -1, error: "no packet tunnel provider")) }
        return
    }
    provider.applySettings(h: h, reqID: reqID, json: data)  // returns at once
}

private func goSecretGet(_ ctx: UnsafeMutableRawPointer?, _ name: UnsafePointer<CChar>?, _ found: UnsafeMutablePointer<Int32>?) -> UnsafeMutablePointer<CChar>? {
    guard let found else { return nil }  // nowhere to answer
    guard let hub = BridgeHub.from(ctx), let name else {
        found.pointee = -1  // an error, never "not found"
        return nil
    }
    let r = SecretABI.answer(hub.current.1, String(cString: name), log: hub.log)
    found.pointee = r.found
    return r.value
}

private func goSecretPut(_ ctx: UnsafeMutableRawPointer?, _ name: UnsafePointer<CChar>?, _ value: UnsafePointer<CChar>?) -> Int32 {
    guard let hub = BridgeHub.from(ctx), let name, let value else { return -1 }
    let item = String(cString: name)
    guard let store = hub.current.1 else {
        hub.log("secret_put \(item): no Keychain store")
        return -1
    }
    return SecretABI.put(store, item, Data(bytes: value, count: strlen(value)), log: hub.log)
}

private func goSecretReplace(_ ctx: UnsafeMutableRawPointer?, _ name: UnsafePointer<CChar>?, _ value: UnsafePointer<CChar>?) -> Int32 {
    guard let hub = BridgeHub.from(ctx), let name, let value else { return -1 }
    let item = String(cString: name)
    guard let store = hub.current.1 else {
        hub.log("secret_replace \(item): no Keychain store")
        return -1
    }
    return SecretABI.replace(store, item, Data(bytes: value, count: strlen(value)), log: hub.log)
}

private func goSecretDelete(_ ctx: UnsafeMutableRawPointer?, _ name: UnsafePointer<CChar>?) -> Int32 {
    guard let hub = BridgeHub.from(ctx), let name else { return -1 }
    let item = String(cString: name)
    guard let store = hub.current.1 else {
        hub.log("secret_delete \(item): no Keychain store")
        return -1
    }
    return SecretABI.delete(store, item, log: hub.log)
}

/// lc_settings_done for one answer; a refusal (a stale request, say) is
/// logged by Go and here.
func answerSettings(_ hub: BridgeHub, _ a: SettingsAnswer) {
    let h = a.handle
    let rc: Int32
    if let err = a.error {
        rc = err.withCString { lc_settings_done(h, a.reqID, a.fd, $0) }
    } else {
        rc = lc_settings_done(h, a.reqID, a.fd, nil)
    }
    if rc != 0 { hub.log("lc_settings_done(\(h), \(a.reqID)): \(LCCode.text(rc))") }
}

/// The Go node over the C ABI. It remembers the live handle, so stopTunnel
/// can stop a start still in progress.
final class LCEngine: NodeEngine {
    private let hub: BridgeHub
    private let lock = NSLock()
    private var live: Int32 = 0

    init(hub: BridgeHub) { self.hub = hub }

    var handle: Int32 {
        lock.lock(); defer { lock.unlock() }
        return live
    }

    /// The config carries the pre-auth key: it is never logged.
    func start(configJSON: Data) -> Int32 {
        let h = String(decoding: configJSON, as: UTF8.self).withCString { lc_start($0) }
        if h > 0 {
            lock.lock(); live = h; lock.unlock()
        }
        return h
    }

    func status(_ h: Int32) -> Data? {
        guard let p = lc_status(h) else { return nil }
        defer { lc_free(p) }
        return Data(bytes: p, count: strlen(p))
    }

    /// lc_resolve's JSON for name (the app's resolve field); nil for a bad
    /// handle or name (lc_resolve logged why).
    func resolve(_ h: Int32, _ name: String) -> Data? {
        guard let p = name.withCString({ lc_resolve(h, $0) }) else { return nil }
        defer { lc_free(p) }
        return Data(bytes: p, count: strlen(p))
    }

    /// lc_ping's JSON for target (a peer's overlay address or name): the
    /// pong's path and round trip, or Go's error. It blocks up to timeoutMS
    /// for the pong (lc_stop ends the wait), so never call it on the
    /// provider's serial queue. Nil for a bad handle or target (lc_ping
    /// logged why).
    func ping(_ h: Int32, _ target: String, timeoutMS: Int64) -> Data? {
        guard let p = target.withCString({ lc_ping(h, $0, timeoutMS) }) else { return nil }
        defer { lc_free(p) }
        return Data(bytes: p, count: strlen(p))
    }

    func stop(_ h: Int32) {
        let rc = lc_stop(h)
        if rc != 0 { hub.log("lc_stop(\(h)): \(LCCode.text(rc))") }
        lock.lock()
        if live == h { live = 0 }
        lock.unlock()
    }

    func sleep(_ h: Int32) {
        let rc = lc_sleep(h)
        if rc != 0 { hub.log("lc_sleep(\(h)): \(LCCode.text(rc))") }
    }

    func wake(_ h: Int32) {
        let rc = lc_wake(h)
        if rc != 0 { hub.log("lc_wake(\(h)): \(LCCode.text(rc))") }
    }

    func linkChanged(_ path: Data) {
        let h = handle
        guard h > 0 else { return }
        let rc = String(decoding: path, as: UTF8.self).withCString { lc_link_changed(h, $0) }
        if rc != 0 { hub.log("lc_link_changed(\(h)): \(LCCode.text(rc))") }
    }

    func emitEvent(_ h: Int32, _ eventJSON: Data) {
        let rc = String(decoding: eventJSON, as: UTF8.self).withCString { lc_emit_event(h, $0) }
        if rc != 0 { hub.log("lc_emit_event(\(h)): \(LCCode.text(rc))") }
    }

    func emitEvent(_ event: TelemetryEventPayload) {
        let h = handle
        guard h > 0, let js = event.encodeJSON() else { return }
        emitEvent(h, js)
    }

    func updatePrefs(_ h: Int32, exitNode: String, acceptRoutes: Bool) -> Int32 {
        guard let js = try? PrefsUpdate.json(exitNode: exitNode, acceptRoutes: acceptRoutes) else { return -1 }
        let rc = String(decoding: js, as: UTF8.self).withCString { lc_update_prefs(h, $0) }
        if rc != 0 { hub.log("lc_update_prefs(\(h)): \(LCCode.text(rc))") }
        return rc
    }
}
