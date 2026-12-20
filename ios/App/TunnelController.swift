import Foundation
import LochnessShared
import NetworkExtension
import os
import UIKit

/// The app's one screen's state: the saved VPN configuration
/// (NETunnelProviderManager), Connect/Disconnect, Forget server and the
/// status poll. The decisions live in LochnessShared (ConnectForm,
/// ProviderConfig, StatusScreen, ContainerFiles).
@MainActor
final class TunnelController: ObservableObject {
    @Published var form = ConnectForm()
    /// "Connect on demand" (default off); saved on the VPN configuration
    /// at the next Connect.
    @Published var onDemand: OnDemandMode = .off
    @Published private(set) var vpnStatus: NEVPNStatus = .invalid
    /// The status lines; async answers go through it (stale ones dropped).
    @Published private var screen = StatusScreen()
    var summary: String { screen.summary }
    var warning: String? { screen.warning }
    var peers: [String] { screen.peers }
    var diagnostics: String? { screen.diagnostics }
    @Published var error: String?
    /// The resolve field (MagicDNS records, through the extension) and
    /// its result line.
    @Published var resolveName = ""
    @Published private(set) var resolveResult: String?
    private var resolveEpoch = 0
    private var prefsEpoch = 0
    /// Each peer's on-demand ping (by peer id), kept here since the status
    /// poll rebuilds the rows; a per-peer epoch drops a stale answer.
    @Published private(set) var pingStates: [UInt64: PeerPingState] = [:]
    private var pingEpochs: [UInt64: Int] = [:]
    /// The exit-node picker's choices (None, peers offering one, the saved
    /// choice).
    var exitChoices: [ExitNodePicker.Choice] { screen.exitChoices(selected: form.exitNode) }
    var isConfigured: Bool { form.isConfigured }

    /// Own node name (live status preferred, else configured hostname).
    var selfNodeName: String? {
        if let name = screen.last?.selfNode?.name, !name.isEmpty { return name }
        let host = form.hostname.trimmingCharacters(in: .whitespacesAndNewlines)
        return host.isEmpty ? nil : host
    }

    /// Own overlay IP without CIDR suffix (tap-to-copy on main status card).
    var selfOverlayIP: String? {
        guard let raw = screen.last?.selfNode?.addresses?.first, !raw.isEmpty else { return nil }
        return OverlayAddress.display(raw)
    }

    var statusPill: StatusPill {
        StatusPill.resolve(
            phase: phase,
            isConnected: vpnStatus == .connected,
            isReasserting: vpnStatus == .reasserting,
            isForgotten: screen.isForgotten,
            backendState: screen.statusSnapshot?.backendState,
            isConfigured: isConfigured
        )
    }

    var warningBanners: [WarningBanner] {
        WarningClassifier.banners(
            status: screen.statusSnapshot,
            selectedExitNode: form.exitNode,
            fallbackWarning: warning,
            error: error
        )
    }

    var totalPeerCount: Int { screen.last?.peers?.count ?? 0 }

    func peerSections(query: String) -> [PeerSection] {
        PeerDirectory.sections(
            peers: screen.last?.peers ?? [],
            selectedExitNode: form.exitNode,
            query: query
        )
    }

    var bridgeMetrics: BridgeMetrics? {
        screen.statusSnapshot.map(BridgeMetrics.init(status:))
    }

    private let logger = Logger(subsystem: Bundle.main.bundleIdentifier ?? "lochness", category: "app")
    private var manager: NETunnelProviderManager?
    private var saved: ProviderConfig?
    private var store: KeychainStore?
    private var files: ContainerFiles?
    private var debugLog: DebugLog?
    private var poll: Timer?
    private var pollGate = PollGate()
    private var observer: NSObjectProtocol?
    /// Re-authenticate's steps: stop, wait for off, then write and connect.
    private let reauth = ReauthFlow()

    var isOn: Bool { [.connected, .connecting, .reasserting].contains(vpnStatus) }
    private var phase: VPNPhase { VPNPhase(manager?.connection.status ?? .invalid) }
    private var now: TimeInterval { ProcessInfo.processInfo.systemUptime }

    init() {
        do {
            let info = Bundle.main.infoDictionary
            store = try KeychainStore(info: info)
            let group = try InfoKeys.values(info).appGroupID
            guard let dir = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) else {
                throw LochnessError.file("No App Group container for \(group): check the app-groups entitlement")
            }
            files = ContainerFiles(dir: dir)
            debugLog = DebugLog(dir: dir)
        } catch {
            fail(error)
        }
        observer = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.statusChanged() }
        }
        Task { await load() }
    }

    private func load() async {
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = all.first
            onDemand = OnDemandNE.mode(of: manager?.onDemandRules)
            if let proto = manager?.protocolConfiguration as? NETunnelProviderProtocol, let d = proto.providerConfiguration {
                let c = try ProviderConfig(dictionary: d)
                saved = c
                form = ConnectForm(c)
            }
            if saved == nil && form.hostname.isEmpty { form.hostname = UIDevice.current.name }
            statusChanged()
        } catch {
            fail(error)
        }
    }

    /// Visible: start foreground polling if the scene is active.
    func appeared() {
        applyPollTransition(pollGate.setVisible(true))
    }

    /// View disappeared: pause foreground polling.
    func disappeared() {
        applyPollTransition(pollGate.setVisible(false))
    }

    /// Scene phase changed: pause polling when not `.active`, resume on `.active`.
    func setSceneActive(_ active: Bool) {
        applyPollTransition(pollGate.setSceneActive(active))
    }

    private func applyPollTransition(_ transition: PollGate.Transition) {
        switch transition {
        case .start:
            perform(reauth.vpnChanged(phase: phase, now: now))
            poll?.invalidate()
            poll = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
                Task { @MainActor in self?.refresh() }
            }
            refresh()
        case .stop:
            poll?.invalidate()
            poll = nil
        case .unchanged:
            break
        }
    }

    func copyToClipboard(_ text: String) {
        UIPasteboard.general.string = text
    }

    func setOn(_ on: Bool) {
        reauth.cancel()  // the user's own Connect or Disconnect wins
        Task {
            if on { await connect() } else { await disconnect() }
        }
    }

    /// Updates Exit Node; while connected, applies live via set_prefs and persists
    /// ProviderConfig without tearing down the tunnel.
    func setExitNode(_ value: String) {
        guard form.exitNode != value else { return }
        form.exitNode = value
        applyLivePrefsIfConnected()
    }

    /// Updates Use subnet routes; while connected, applies live via set_prefs and
    /// persists ProviderConfig without tearing down the tunnel.
    func setAcceptRoutes(_ value: Bool) {
        guard form.acceptRoutes != value else { return }
        form.acceptRoutes = value
        applyLivePrefsIfConnected()
    }

    /// Updates Connect on demand; while connected, persists onDemandRules and
    /// isOnDemandEnabled without tearing down the tunnel. While disconnected,
    /// never enables isOnDemandEnabled (applies at the next Connect).
    func setOnDemand(_ mode: OnDemandMode) {
        guard onDemand != mode else { return }
        onDemand = mode
        guard vpnStatus == .connected || vpnStatus == .reasserting, let base = saved else { return }
        Task {
            error = nil
            do {
                try await save(base, connecting: vpnStatus == .connected || vpnStatus == .reasserting)
            } catch {
                fail(error)
            }
        }
    }

    private func applyLivePrefsIfConnected() {
        guard vpnStatus == .connected || vpnStatus == .reasserting, let session = manager?.connection as? NETunnelProviderSession else { return }
        prefsEpoch += 1
        let epoch = prefsEpoch
        let updated: ProviderConfig
        do {
            let base = try saved ?? form.config()
            updated = try base.updatingPrefs(exitNode: form.exitNode, acceptRoutes: form.acceptRoutes)
        } catch {
            fail(error)
            return
        }
        error = nil
        do {
            try session.sendProviderMessage(AppMessage.setPrefs(exitNode: updated.exitNode, acceptRoutes: updated.acceptRoutes).data) { [weak self] data in
                let err = AppMessage.setPrefsError(data)
                Task { @MainActor in
                    guard let self, self.prefsEpoch == epoch else { return }
                    if let err {
                        self.error = err
                        return
                    }
                    do {
                        try await self.save(updated, connecting: self.vpnStatus == .connected || self.vpnStatus == .reasserting)
                    } catch {
                        self.fail(error)
                    }
                    self.refresh()
                }
            }
        } catch {
            fail(error)
        }
    }

    /// Connect with the form (a malformed URL or key is refused before
    /// saving), or with a committed Re-authenticate request's config, whose
    /// key is already in the Keychain (the Connect key field is not stored
    /// over it).
    private func connect(_ given: ReauthRequest? = nil) async {
        error = nil
        do {
            let c = try given?.config ?? form.config()
            let authKey = form.authKey.trimmingCharacters(in: .whitespacesAndNewlines)
            if given == nil, !authKey.isEmpty {
                guard let store else { throw LochnessError.invalidInput("The Keychain is not available") }
                try store.replace(KeychainStore.authKeyItem, Data(authKey.utf8))
                form.authKey = ""
            }
            try await save(c, connecting: true)
            try manager?.connection.startVPNTunnel()
        } catch {
            fail(error)
        }
    }

    /// With on-demand enabled the system would start the tunnel again
    /// at once, so on-demand is switched off (and saved) first; the rules
    /// stay, and the next Connect enables them again. If that save fails
    /// the tunnel is left on and the error shown (OnDemandSwitch).
    @discardableResult
    private func disconnect() async -> Bool {
        if let m = manager {
            do {
                try await OnDemandSwitch.offBeforeDisconnect(ManagerPrefs(m))
            } catch {
                fail(error)
                return false
            }
        }
        manager?.connection.stopVPNTunnel()
        return true
    }

    /// Re-authenticate (an expired node key): ReauthFlow decides the
    /// order; the key and the marker are written only once the tunnel is
    /// down, then the tunnel connects with the request's configuration.
    /// The key is never logged or shown.
    func reauthenticate() {
        error = nil
        do {
            guard let r = try form.reauthRequest() else { return }
            perform(reauth.tap(r, phase: phase, now: now))
        } catch {
            fail(error)
        }
    }

    private func perform(_ a: ReauthAction) {
        switch a {
        case .none:
            break
        case .disconnect:
            Task {
                let ok = await disconnect()
                perform(reauth.disconnected(ok: ok, phase: phase, now: now))
            }
        case .commitAndConnect(let r):
            do {
                guard let store, let files else { throw LochnessError.file("The Keychain or the App Group container is not available") }
                _ = try r.commit(store: store, files: files)
                form.reauthCommitted(r)
                logger.log("re-authenticate: pre-auth key stored, force-reauth marker written")
            } catch {
                fail(error)
                return
            }
            Task { await connect(r) }
        case .failed(let why):
            error = why + (error.map { "\n" + $0 } ?? "")  // with the stop's own error, if any
        }
    }

    /// After the user confirmed: disconnect, clear the pin (field and saved
    /// configuration), remove last-status.json and write the marker.
    func forgetServer() {
        reauth.cancel()  // no pending Re-authenticate connect on top of Forget
        Task {
            error = nil
            if isOn, !(await disconnect()) { return }
            do {
                guard let files else { throw LochnessError.file("The App Group container is not available") }
                if let c = try form.forget(saved: saved, files: files) { try await save(c, connecting: false) }
                screen.forgot()
            } catch {
                fail(error)
            }
        }
    }

    /// Saves the configuration with the on-demand rules; on demand is
    /// enabled only by a Connect (OnDemandRules.enabled).
    private func save(_ c: ProviderConfig, connecting: Bool) async throws {
        let m = manager ?? NETunnelProviderManager()
        let proto = (m.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
        proto.serverAddress = c.serverURL
        proto.providerConfiguration = c.dictionary
        m.protocolConfiguration = proto
        m.localizedDescription = "lochness"
        m.isEnabled = true
        m.onDemandRules = OnDemandNE.rules(OnDemandRules.rules(onDemand))
        m.isOnDemandEnabled = OnDemandRules.enabled(onDemand, connecting: connecting)
        try await m.saveToPreferences()
        try await m.loadFromPreferences()  // a fresh manager must be reloaded before it can connect
        manager = m
        saved = c
    }

    private func statusChanged() {
        vpnStatus = manager?.connection.status ?? .invalid
        screen.vpnChanged(isOn: isOn)
        if !isOn {
            // Results belong to the tunnel that measured them; bumping the
            // epochs drops answers still in flight.
            for id in pingStates.keys { pingEpochs[id, default: 0] += 1 }
            pingStates = [:]
        }
        refresh()
        perform(reauth.vpnChanged(phase: phase, now: now))
    }

    /// Connected: ask the extension. Disconnected: show the hand-off of a
    /// failed start (last-status.json), else the system's last error.
    /// Triggers an immediate status refresh (e.g. after closing the exit-node portal).
    func refreshNow() {
        refresh()
    }

    private func refresh() {
        guard isOn, let session = manager?.connection as? NETunnelProviderSession else {
            showDisconnected()
            return
        }
        let asked = screen.epoch
        do {
            try session.sendProviderMessage(AppMessage.status.data) { [weak self] data in
                let r = data.map(AppMessage.decodeReply) ?? .error("no reply from the extension")
                Task { @MainActor in self?.screen.reply(r, asked: asked) }
            }
        } catch {
            logger.log("sendProviderMessage: \(error.localizedDescription, privacy: .public)")
            screen.reply(.error("disconnected"), asked: asked)
        }
    }

    /// Asks the extension to resolve the typed name (connected only).
    func resolve() {
        // Every request, the refused one too, bumps the epoch: a late answer
        // to an older request never overwrites a newer request's text
        // ("Connect first" included).
        resolveEpoch += 1
        let epoch = resolveEpoch
        guard isOn, let session = manager?.connection as? NETunnelProviderSession else {
            resolveResult = "Connect first: names are resolved by the running tunnel"
            return
        }
        resolveResult = "resolving..."
        do {
            try session.sendProviderMessage(AppMessage.resolve(resolveName).data) { [weak self] data in
                let text = AppMessage.resolveText(data)
                Task { @MainActor in
                    guard let self, self.resolveEpoch == epoch else { return }
                    self.resolveResult = text
                }
            }
        } catch {
            resolveResult = error.localizedDescription
        }
    }

    /// A peer row's ping state (idle until its first ping).
    func pingState(for peer: PeerRow) -> PeerPingState { pingStates[peer.id] ?? .idle }

    /// Pings peer once through the extension (connected only): the row
    /// shows a spinner, then the pong's path and round trip, or the error.
    /// The ping goes to the peer's overlay address (a name may match
    /// several peers). A repeat tap while one is in flight starts a fresh
    /// one; only the newest answer is shown.
    func ping(_ peer: PeerRow) {
        let id = peer.id
        let epoch = (pingEpochs[id] ?? 0) + 1
        pingEpochs[id] = epoch
        guard let target = peer.pingTarget else {
            pingStates[id] = .failed("This peer has no overlay address to ping")
            return
        }
        guard isOn, let session = manager?.connection as? NETunnelProviderSession else {
            pingStates[id] = .failed("Connect first: peers are pinged by the running tunnel")
            return
        }
        pingStates[id] = .pinging
        do {
            try session.sendProviderMessage(AppMessage.ping(target).data) { [weak self] data in
                let state = AppMessage.pingState(data)
                Task { @MainActor in
                    guard let self, self.pingEpochs[id] == epoch else { return }
                    self.pingStates[id] = state
                    if case .result = state { self.refresh() }  // the status's path latency follows the pong
                }
            }
        } catch {
            pingStates[id] = .failed(error.localizedDescription)
        }
    }

    private func showDisconnected() {
        var last: ContainerFiles.LastStatus?
        do {
            last = try files?.readLastStatus()
        } catch {
            logger.error("last-status.json: \(error.localizedDescription, privacy: .public)")
        }
        guard screen.disconnected(last: last) else { return }
        let asked = screen.epoch
        manager?.connection.fetchLastDisconnectError { [weak self] err in
            let text = err?.localizedDescription
            Task { @MainActor in self?.screen.lastDisconnectError(text, asked: asked) }
        }
    }

    /// Copies a redacted debug report (current status + persisted tunnel.log)
    /// to the clipboard for troubleshooting without USB + Console.app.
    func copyDebugReport() {
        let statusName: String
        switch vpnStatus {
        case .invalid: statusName = "invalid"
        case .disconnected: statusName = "disconnected"
        case .connecting: statusName = "connecting"
        case .connected: statusName = "connected"
        case .reasserting: statusName = "reasserting"
        case .disconnecting: statusName = "disconnecting"
        @unknown default: statusName = "unknown(\(vpnStatus.rawValue))"
        }
        let text = DebugReport.format(summary: summary, vpnStatus: statusName, onDemand: onDemand.label,
                                      warning: warning, error: error, diagnostics: diagnostics, peers: peers,
                                      log: debugLog?.read() ?? "")
        UIPasteboard.general.string = text
    }

    private func fail(_ e: Error) {
        logger.error("\(e.localizedDescription, privacy: .public)")
        error = e.localizedDescription
    }
}

/// NETunnelProviderManager as OnDemandSwitch sees it.
private final class ManagerPrefs: OnDemandPreferences {
    private let m: NETunnelProviderManager
    init(_ m: NETunnelProviderManager) { self.m = m }
    var isOnDemandEnabled: Bool {
        get { m.isOnDemandEnabled }
        set { m.isOnDemandEnabled = newValue }
    }
    func savePreferences() async throws { try await m.saveToPreferences() }
}
