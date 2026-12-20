import Foundation
import LochnessShared
import Network
import NetworkExtension

/// The Packet Tunnel Provider: thin glue from NetworkExtension to the Go
/// node (LochnessKit) through LochnessShared's tested logic.
final class PacketTunnelProvider: NEPacketTunnelProvider, SettingsTarget {
    private let hub = BridgeHub.shared
    /// Serial queue for the provider's own work; Go callbacks hop onto it
    /// and never wait on it.
    private let queue = DispatchQueue(label: "lochness.tunnel")
    private lazy var engine = LCEngine(hub: hub)
    private lazy var scheduler = QueueScheduler(queue: queue)
    private var applier: SettingsApplier?
    private var starter: TunnelStarter?
    private var pathMonitor: NWPathMonitor?
    /// `reasserting` while a path change is handled (LochnessShared
    /// Reasserting); made with the path monitor.
    private var reassert: ReassertDriver?
    /// Deletes the pre-auth key once this start's node is registered.
    private var authKeyDrop: AuthKeyDrop?
    /// The bring-up diagnostics line, logged when it changes (docs/ios.md).
    private lazy var diagnostics = DiagnosticsLog(log: hub.log)
    /// Rate-limits `wake` Mach footprint telemetry to at most once per 60s.
    private var wakeFootprintLimiter = EventRateLimiter(interval: 60)
    /// Wall time of the first sleep since the last wake; suppresses log and
    /// 2 s follow-up timer churn for iOS micro-sleeps (< 10 s).
    private var lastSleepAt: Date?
    private static let minLogSleepSeconds: TimeInterval = 10

    /// Every read and write of the provider's state (applier, starter,
    /// pathMonitor, reassert, authKeyDrop, engine, scheduler) happens on
    /// `queue`; NetworkExtension calls in on its own thread, so this hops.
    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        hub.log("startTunnel")
        let info = Bundle.main.infoDictionary
        let providerConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        queue.async { [self] in
            var files: ContainerFiles?
            do {
                let group = try InfoKeys.values(info).appGroupID
                guard let dir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
                    throw LochnessError.start("No App Group container for \(group): check the app-groups entitlement")
                }
                hub.attachLog(dir: dir)
                let container = ContainerFiles(dir: dir)
                files = container
                let cfg = try ProviderConfig(dictionary: providerConfig)
                let store = try KeychainStore(info: info)
                var authKey: String?
                var authKeyData: Data?
                if case .found(let d) = try store.get(KeychainStore.authKeyItem) {
                    (authKey, authKeyData) = (String(decoding: d, as: UTF8.self), d)
                }
                // Whether the extension sees what the app wrote: the App
                // Group as Keychain access group (never the key itself).
                hub.log("pre-auth key \(authKey != nil ? "read from" : "not in") the Keychain (service \(store.service), access group \(store.accessGroup))")
                let forget = container.forgetRequested
                if forget { hub.log("forget-server marker present: forgetting the server at start") }
                let reauthToken = container.reauthToken()
                let reauth = reauthToken != nil
                if reauth { hub.log("force-reauth marker present: rotating the node key at start (pre-auth key \(authKey != nil ? "present" : "missing"))") }
                let js = try StartConfig.json(cfg, authKey: authKey, stateDir: dir.path, forgetServer: forget, forceReauth: reauth)
                try hub.attach(self, store: store)
                // One tunnel at a time (lc_start refuses a second): end any
                // earlier start and stop its handle first.
                endTunnel()
                let drop = AuthKeyDrop(store: store, read: authKeyData, log: hub.log)
                authKeyDrop = drop
                let applier = SettingsApplier(target: self, scheduler: scheduler, findFD: { UtunFinder().find() },
                                              answer: { [hub] a in answerSettings(hub, a) }, log: hub.log)
                let starter = TunnelStarter(engine: engine, files: container, scheduler: scheduler, log: hub.log)
                (self.applier, self.starter) = (applier, starter)
                starter.start(configJSON: js, reauthToken: reauthToken, authKey: drop) { [self] result in
                    switch result {
                    case .success(let o):
                        hub.log("tunnel \(o.handle) up (\(o.status.backendState))")
                        diagnostics.note(o.status)
                        emitFootprint(detail: "tunnel_up", interface: o.status.bridge?.defaultInterface)
                        startPathMonitor()
                        completionHandler(nil)
                    case .failure(let e):
                        // A cancelled start completes here too, maybe after a
                        // new start installed its own pair: clear only ours.
                        if self.starter === starter { (self.applier, self.starter) = (nil, nil) }
                        completionHandler(Self.nsError(e.localizedDescription))
                    }
                }
            } catch {
                let why = error.localizedDescription
                hub.log("startTunnel failed: \(why)")
                do {
                    try files?.writeLastStatus(error: why, statusJSON: nil)
                } catch {
                    hub.log(error.localizedDescription)
                }
                completionHandler(Self.nsError(why))
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        hub.log("stopTunnel (reason \(reason.rawValue))")
        queue.async { [self] in
            engine.emitEvent(.stopTunnel(reasonCode: reason.rawValue, physFootprintBytes: MachFootprint.bytes()))
            endTunnel()
            completionHandler()
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        queue.async { [self] in
            let h = engine.handle
            // A ping waits up to AppMessage.pingTimeoutMS for its pong: it
            // runs off the serial queue, so status polls, sleep, wake and
            // stopTunnel never wait behind it (lc_ping may be called from
            // any thread; lc_stop ends its wait).
            if case .ping? = try? AppMessage.decode(messageData) {
                let pinger = self.engine
                DispatchQueue.global(qos: .userInitiated).async {
                    let reply = AppMessage.reply(to: messageData, status: { nil }, ping: { target in
                        h > 0 ? pinger.ping(h, target, timeoutMS: AppMessage.pingTimeoutMS) : nil
                    })
                    completionHandler?(reply)
                }
                return
            }
            let reply = AppMessage.reply(
                to: messageData,
                status: { h > 0 ? engine.status(h) : nil },
                resolve: { name in h > 0 ? engine.resolve(h, name) : nil },
                setPrefs: { exitNode, acceptRoutes in h > 0 ? engine.updatePrefs(h, exitNode: exitNode, acceptRoutes: acceptRoutes) : nil }
            )
            if case .status(let s) = AppMessage.decodeReply(reply) {
                authKeyDrop?.note(s)
                diagnostics.note(s)
            }
            completionHandler?(reply)
        }
    }

    /// The device is going to sleep: tell the node (nothing is torn down;
    /// the system may suspend the extension until wake()).
    override func sleep(completionHandler: @escaping () -> Void) {
        queue.async { [self] in
            if lastSleepAt == nil { lastSleepAt = Date() }
            let h = engine.handle
            if h > 0 { engine.sleep(h) }
            completionHandler()
        }
    }

    /// The device woke: the node rebinds once, re-probes its paths and
    /// records last_wake_gap_ms; the roaming line logs the evidence
    /// (docs/ios.md, M-8.2). Micro-sleeps (< 10 s) skip redundant logging
    /// and the 2 s follow-up timer so locked-screen churn stays quiet.
    override func wake() {
        queue.async { [self] in
            let slept = lastSleepAt.map { Date().timeIntervalSince($0) }
            lastSleepAt = nil
            let realWake = slept == nil || slept! >= Self.minLogSleepSeconds
            if realWake { hub.log("wake") }
            let h = engine.handle
            guard h > 0 else { return }
            engine.wake(h)
            if wakeFootprintLimiter.shouldEmit() {
                emitFootprint(detail: "wake", interface: liveStatus()?.bridge?.defaultInterface)
            }
            if realWake {
                // The roaming line (rebinds, wakes, last_wake_gap_ms) now and
                // 2 s later: a changed network rebinds through the node's own
                // goroutine, so the count may move after this turn (M-8.2).
                noteRoaming()
                scheduler.after(2) { [weak self] in self?.noteRoaming() }
            }
        }
    }

    // MARK: Go callbacks (from BridgeHub)

    /// apply_settings: returns at once; the answer comes from SettingsApplier,
    /// or at once for a stopped or replaced tunnel (SettingsRoute).
    func applySettings(h: Int32, reqID: Int64, json: Data) {
        queue.async { [self] in
            switch SettingsRoute.of(handle: h, live: engine.handle, hasApplier: applier != nil) {
            case .apply:
                applier?.apply(reqID: reqID, settingsJSON: json, handle: h)
            case .refuse(let why):
                hub.log("apply_settings \(reqID) for tunnel \(h): \(why); answering failed")
                answerSettings(hub, SettingsAnswer(handle: h, reqID: reqID, fd: -1, error: why))
            }
        }
    }

    // MARK: SettingsTarget

    func setTunnelNetworkSettings(_ settings: NEPacketTunnelNetworkSettings?, completion: @escaping (Error?) -> Void) {
        super.setTunnelNetworkSettings(settings, completionHandler: completion)
    }

    // MARK: helpers

    /// On `queue`: ends a start in progress (it completes without writing
    /// last-status.json), the path monitor and the live handle, and drops
    /// the applier and starter so the provider can be freed and a late
    /// apply_settings is refused.
    private func endTunnel() {
        starter?.cancel()
        pathMonitor?.cancel()
        pathMonitor = nil
        reassert?.cancel()
        reassert = nil
        let h = engine.handle
        if h > 0 { engine.stop(h) }
        wakeFootprintLimiter = EventRateLimiter(interval: 60)
        lastSleepAt = nil
        (applier, starter) = (nil, nil)
    }

    /// On `queue`: logs the live tunnel's diagnostics when they changed
    /// (a path update fills default_interface; the monitor starts only
    /// after the start completed).
    private func noteDiagnostics() {
        if let s = liveStatus() { diagnostics.note(s) }
    }

    /// On `queue`: logs the live tunnel's roaming line, changed or not.
    private func noteRoaming() {
        if let s = liveStatus() { diagnostics.noteRoaming(s, always: true) }
    }

    /// On `queue`: the live tunnel's decoded status, nil without one (a
    /// decode failure is logged).
    private func liveStatus() -> NodeStatus? {
        let h = engine.handle
        guard h > 0, let js = engine.status(h) else { return nil }
        do {
            return try NodeStatus.decode(js)
        } catch {
            hub.log("status: \(error.localizedDescription)")
            return nil
        }
    }

    /// On `queue`. An unsatisfied path keeps the node running (no
    /// teardown, unlike wireguard-apple's temporaryShutdown): the node
    /// rebinds by itself when the network is back.
    private func startPathMonitor() {
        hub.log("path monitor started")
        reassert = ReassertDriver(scheduler: scheduler, status: { [weak self] in self?.liveStatus() },
                                  apply: { [weak self] on in self?.reasserting = on },
                                  onTransition: { [weak self] on, durationMS, reason in
                                      guard let self else { return }
                                      let iface = self.liveStatus()?.bridge?.defaultInterface
                                      self.engine.emitEvent(.reasserting(on: on, durationMS: durationMS, reason: reason,
                                                                         interface: iface,
                                                                         physFootprintBytes: MachFootprint.bytes()))
                                  },
                                  log: hub.log)
        let m = NWPathMonitor()
        var lastSnap: PathSnapshot?
        var lastSeq: UInt64 = 0
        m.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let snap = Self.snapshot(path)
            if case .unsatisfied = snap.status { self.hub.log("path: unsatisfied") }
            self.engine.linkChanged(PathEncoder.encode(snap))
            let s = self.liveStatus()
            let seq = s?.bridge?.linkSeq ?? 0
            self.reassert?.pathChanged(snap.status, linkSeq: seq)
            let changed = lastSnap == nil || snap != lastSnap || seq > lastSeq
            lastSnap = snap
            lastSeq = max(lastSeq, seq)
            if changed, let s { self.diagnostics.note(s) }
        }
        m.start(queue: queue)
        pathMonitor = m
    }

    /// NWPath -> PathSnapshot: the status, and the first interface that is
    /// not a tunnel (type other) as the default interface.
    private static func snapshot(_ p: Network.NWPath) -> PathSnapshot {
        let status: PathSnapshot.Status
        switch p.status {
        case .satisfied: status = .satisfied
        case .unsatisfied: status = .unsatisfied
        case .requiresConnection: status = .requiresConnection
        @unknown default: status = .unsatisfied
        }
        let iface = p.availableInterfaces.first { $0.type != .other }?.name ?? ""
        return PathSnapshot(status: status, interface: iface, expensive: p.isExpensive)
    }

    /// On `queue`: emits a Mach `phys_footprint` snapshot to Go telemetry.
    private func emitFootprint(detail: String, interface: String? = nil) {
        guard let bytes = MachFootprint.bytes() else { return }
        engine.emitEvent(.footprint(bytes: bytes, interface: interface, detail: detail))
    }

    private static func nsError(_ text: String) -> NSError {
        NSError(domain: "lochness", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }
}
