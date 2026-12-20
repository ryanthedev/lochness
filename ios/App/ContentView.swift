import LochnessShared
import SwiftUI

/// Daily-driver main screen: status card with big Connect toggle and tap-to-copy
/// overlay IP, actionable top warning banners, quick live Exit Node bar, and a
/// searchable Online/Offline Peers list.
struct ContentView: View {
    @StateObject private var c = TunnelController()
    @Environment(\.scenePhase) private var scenePhase

    @State private var searchQuery = ""
    @State private var showSettings = false
    @State private var settingsFocusReauth = false
    @State private var showDiagnostics = false
    @State private var showExitPortal = false
    @State private var copiedSelfIP = false
    @State private var copiedPeerID: UInt64?
    @AppStorage("exitPortalURL") private var exitPortalURL = ExitPortalURL.defaultURL

    var body: some View {
        NavigationStack {
            List {
                if !c.isConfigured && !c.isOn {
                    unconfiguredSection
                } else {
                    statusSection
                    if !c.warningBanners.isEmpty {
                        warningsSection
                    }
                    exitNodeSection
                    peersSections
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle("lochness")
            .searchable(text: $searchQuery, prompt: "Search peers")
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        showDiagnostics = true
                    } label: {
                        Image(systemName: "waveform.path.ecg")
                    }
                    .accessibilityLabel("Diagnostics")

                    Button {
                        settingsFocusReauth = false
                        showSettings = true
                    } label: {
                        Image(systemName: "gearshape")
                    }
                    .accessibilityLabel("Settings")
                }
            }
            .sheet(isPresented: $showSettings) {
                SettingsView(c: c, focusReauth: settingsFocusReauth)
            }
            .sheet(isPresented: $showDiagnostics) {
                NavigationStack {
                    DiagnosticsView(c: c, showDoneButton: true)
                }
            }
            .sheet(isPresented: $showExitPortal, onDismiss: { c.refreshNow() }) {
                if let url = ExitPortalURL.parse(exitPortalURL) {
                    SafariView(url: url)
                        .ignoresSafeArea()
                }
            }
        }
        .onAppear {
            c.setSceneActive(scenePhase == .active)
            c.appeared()
        }
        .onDisappear {
            c.disappeared()
        }
        .onChange(of: scenePhase) { newPhase in
            c.setSceneActive(newPhase == .active)
        }
    }

    // MARK: - Unconfigured onboarding

    private var unconfiguredSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    Image(systemName: "network.badge.shield.half.filled")
                        .font(.title2)
                        .foregroundStyle(.tint)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Set Up Lochness")
                            .font(.headline)
                        Text("Enter your server URL and pre-auth key to connect.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
                Button {
                    settingsFocusReauth = false
                    showSettings = true
                } label: {
                    Text("Configure Server")
                        .fontWeight(.semibold)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
            }
            .padding(.vertical, 6)
        }
    }

    // MARK: - Status Card

    private var statusSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 4) {
                        statusPillBadge(c.statusPill)
                        if let name = c.selfNodeName {
                            Text(name)
                                .font(.title3.weight(.semibold))
                                .lineLimit(1)
                        }
                    }
                    Spacer()
                    Toggle("Connect", isOn: Binding(get: { c.isOn }, set: { c.setOn($0) }))
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .tint(.green)
                        .accessibilityLabel("Connect")
                }

                if let ip = c.selfOverlayIP {
                    Button {
                        copySelfIP(ip)
                    } label: {
                        HStack(spacing: 6) {
                            Text(ip)
                                .font(.subheadline.monospaced())
                                .foregroundStyle(.primary)
                            Spacer()
                            Label(
                                copiedSelfIP ? "Copied" : "Copy IP",
                                systemImage: copiedSelfIP ? "checkmark" : "doc.on.doc"
                            )
                            .font(.caption.weight(.medium))
                            .foregroundStyle(copiedSelfIP ? .green : .secondary)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(Color(.secondarySystemGroupedBackground))
                        .overlay(
                            RoundedRectangle(cornerRadius: 8)
                                .stroke(Color(.separator).opacity(0.4), lineWidth: 1)
                        )
                        .cornerRadius(8)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.vertical, 4)
        }
    }

    private func statusPillBadge(_ pill: StatusPill) -> some View {
        let color: Color
        switch pill.tone {
        case .connected: color = .green
        case .connecting: color = .blue
        case .warning: color = .orange
        case .disconnected: color = .secondary
        }
        return HStack(spacing: 6) {
            Circle()
                .fill(color)
                .frame(width: 8, height: 8)
            Text(pill.label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(color)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 4)
        .background(color.opacity(0.14))
        .clipShape(Capsule())
    }

    // MARK: - Actionable Warning Banners

    private var warningsSection: some View {
        Section {
            ForEach(c.warningBanners) { banner in
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                            .padding(.top, 2)
                        Text(banner.message)
                            .font(.footnote)
                            .foregroundStyle(.primary)
                            .textSelection(.enabled)
                    }
                    if let action = banner.action {
                        Button(action.buttonTitle) {
                            handleWarningAction(action)
                        }
                        .font(.footnote.weight(.semibold))
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                    }
                }
                .padding(.vertical, 4)
            }
        }
    }

    private func handleWarningAction(_ action: WarningAction) {
        switch action {
        case .turnOffExitNode:
            c.setExitNode("")
        case .reauthenticate:
            settingsFocusReauth = true
            showSettings = true
        case .openSettings:
            settingsFocusReauth = false
            showSettings = true
        }
    }

    // MARK: - Quick Exit Node Picker

    private var exitNodeSection: some View {
        Section {
            Picker(selection: Binding(get: { c.form.exitNode }, set: { c.setExitNode($0) })) {
                ForEach(c.exitChoices, id: \.self) { choice in
                    Text(choice.label).tag(choice.value)
                }
            } label: {
                Label("Exit Node", systemImage: c.form.exitNode.isEmpty ? "arrow.triangle.branch" : "globe")
            }
            if c.isOn, ExitPortalURL.parse(exitPortalURL) != nil {
                Button {
                    showExitPortal = true
                } label: {
                    Label("Spin Up Exit Node", systemImage: "plus.circle")
                }
            }
        } footer: {
            if !c.form.exitNode.isEmpty {
                Text("All internet traffic and DNS route through \(c.form.exitNode). Changes apply live while connected.")
            }
        }
    }

    // MARK: - Searchable Peers List

    @ViewBuilder
    private var peersSections: some View {
        let sections = c.peerSections(query: searchQuery)
        if sections.isEmpty {
            Section("Peers") {
                if !c.isOn {
                    Text("Connect to see peers on your tailnet.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else if !searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Text("No peers match \"\(searchQuery)\".")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    Text("No peers reported yet.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
        } else {
            ForEach(sections) { section in
                Section("\(section.title) (\(section.peers.count))") {
                    ForEach(section.peers) { peer in
                        peerRow(peer)
                    }
                }
            }
        }
    }

    private func peerRow(_ peer: PeerRow) -> some View {
        let ping = c.pingState(for: peer)
        return HStack(spacing: 10) {
            // Name and address: tap copies the IP. The ping button is a
            // sibling, so each gets its own tap in the List row.
            Button {
                copyPeerIP(peer)
            } label: {
                HStack(spacing: 10) {
                    Circle()
                        .fill(healthColor(peer.health))
                        .frame(width: 9, height: 9)
                        .accessibilityLabel(healthLabel(peer.health))

                    VStack(alignment: .leading, spacing: 2) {
                        Text(peer.name)
                            .font(.body.weight(.medium))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        Text(copiedPeerID == peer.id ? "Copied \(peer.ip)" : peer.ip)
                            .font(.caption.monospaced())
                            .foregroundStyle(copiedPeerID == peer.id ? .green : .secondary)
                            .lineLimit(1)
                        pingResultLine(ping)
                    }

                    Spacer(minLength: 6)

                    HStack(spacing: 5) {
                        if peer.isExitNode {
                            badgePill("Exit", color: .purple)
                        }
                        badgePill(peer.pathLatencyLabel, color: healthColor(peer.health))
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)

            pingButton(peer, state: ping)
        }
        .contextMenu {
            Button {
                c.ping(peer)
            } label: {
                Label("Ping Peer", systemImage: "dot.radiowaves.left.and.right")
            }
            .disabled(peer.pingTarget == nil || ping.isPinging)
            if peer.ip != "-" {
                Button {
                    copyPeerIP(peer)
                } label: {
                    Label("Copy IP (\(peer.ip))", systemImage: "doc.on.doc")
                }
            }
            if !peer.magicDNSName.isEmpty {
                Button {
                    c.copyToClipboard(peer.magicDNSName)
                } label: {
                    Label("Copy MagicDNS Name", systemImage: "globe")
                }
            }
            if peer.offersExitNode {
                if peer.isExitNode {
                    Button {
                        c.setExitNode("")
                    } label: {
                        Label("Turn Off Exit Node", systemImage: "xmark.circle")
                    }
                } else {
                    Button {
                        c.setExitNode(peer.name)
                    } label: {
                        Label("Use as Exit Node", systemImage: "arrow.triangle.branch")
                    }
                }
            }
        }
    }

    /// One-tap ping: a spinner while the pong is awaited.
    @ViewBuilder
    private func pingButton(_ peer: PeerRow, state: PeerPingState) -> some View {
        if state.isPinging {
            ProgressView()
                .controlSize(.small)
                .frame(width: 28, height: 28)
                .accessibilityLabel("Pinging \(peer.name)")
        } else {
            Button {
                c.ping(peer)
            } label: {
                Image(systemName: "dot.radiowaves.left.and.right")
                    .font(.footnote.weight(.semibold))
                    .frame(width: 28, height: 28)
            }
            .buttonStyle(.borderless)
            .disabled(peer.pingTarget == nil)
            .accessibilityLabel("Ping \(peer.name)")
        }
    }

    /// The last ping's live result under the address: its path and round
    /// trip in the result's tone, or the error in red.
    @ViewBuilder
    private func pingResultLine(_ state: PeerPingState) -> some View {
        switch state {
        case .idle:
            EmptyView()
        case .pinging:
            Text("Pinging…")
                .font(.caption2)
                .foregroundStyle(.secondary)
        case .result:
            Label(state.text ?? "", systemImage: "checkmark.circle.fill")
                .font(.caption2.weight(.medium))
                .foregroundStyle(healthColor(state.health))
                .lineLimit(1)
        case .failed:
            Label(state.text ?? "", systemImage: "exclamationmark.circle.fill")
                .font(.caption2)
                .foregroundStyle(.red)
                .lineLimit(2)
        }
    }

    private func healthColor(_ h: PeerHealth) -> Color {
        switch h {
        case .good: return .green
        case .fair: return .yellow
        case .poor: return .orange
        case .unknown: return Color.secondary.opacity(0.6)
        }
    }

    private func healthLabel(_ h: PeerHealth) -> String {
        switch h {
        case .good: return "Healthy path"
        case .fair: return "Slow path"
        case .poor: return "Poor or relayed path"
        case .unknown: return "Path health unknown"
        }
    }

    private func badgePill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(color.opacity(0.14))
            .clipShape(Capsule())
    }

    // MARK: - Clipboard Feedback

    private func copySelfIP(_ ip: String) {
        c.copyToClipboard(ip)
        copiedSelfIP = true
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            copiedSelfIP = false
        }
    }

    private func copyPeerIP(_ peer: PeerRow) {
        guard peer.ip != "-" else { return }
        c.copyToClipboard(peer.ip)
        copiedPeerID = peer.id
        let id = peer.id
        Task {
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            if copiedPeerID == id {
                copiedPeerID = nil
            }
        }
    }
}
