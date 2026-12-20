import LochnessShared
import SwiftUI

/// Dedicated Settings sheet: Server setup, TLS CA, Subnet Routes, Connect on Demand,
/// Re-authenticate, Diagnostics navigation, and Forget Server.
struct SettingsView: View {
    @ObservedObject var c: TunnelController
    var focusReauth = false
    @Environment(\.dismiss) private var dismiss
    @State private var confirmForget = false
    @AppStorage("exitPortalURL") private var exitPortalURL = ExitPortalURL.defaultURL

    private static let reauthAnchor = "settings-reauth-section"

    var body: some View {
        NavigationStack {
            ScrollViewReader { proxy in
                Form {
                    Section("Server") {
                        TextField("Server URL (http://host:port)", text: $c.form.serverURL)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        TextField("Server key (empty: trust on first use)", text: $c.form.serverKey)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.footnote.monospaced())
                        TextField("Hostname", text: $c.form.hostname)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        SecureField("Pre-auth key", text: $c.form.authKey)
                        TextField("TLS CA (PEM, \"system\", or empty)", text: $c.form.tlsCA, axis: .vertical)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.caption2.monospaced())
                            .lineLimit(1...6)
                    }

                    Section {
                        Toggle("Use subnet routes", isOn: Binding(
                            get: { c.form.acceptRoutes },
                            set: { c.setAcceptRoutes($0) }
                        ))
                        Picker("Connect on demand", selection: Binding(
                            get: { c.onDemand },
                            set: { c.setOnDemand($0) }
                        )) {
                            ForEach(OnDemandMode.allCases, id: \.self) { Text($0.label) }
                        }
                        TextField("Exit node portal URL (empty: hide)", text: $exitPortalURL)
                            .keyboardType(.URL)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .font(.footnote.monospaced())
                    } header: {
                        Text("Routing & Connection")
                    } footer: {
                        Text("Both apply live while connected, or at the next Connect.")
                    }

                    Section {
                        SecureField("Fresh pre-auth key", text: $c.form.reauthKey)
                        Button("Re-authenticate") {
                            c.reauthenticate()
                            dismiss()
                        }
                        .disabled(!c.form.canReauthenticate)
                    } header: {
                        Text("Re-authenticate")
                    } footer: {
                        Text("When the node key expired: a fresh pre-auth key registers a new node key while keeping this phone's name and address.")
                    }
                    .id(Self.reauthAnchor)

                    Section("Troubleshooting") {
                        NavigationLink {
                            DiagnosticsView(c: c)
                        } label: {
                            Label("Diagnostics", systemImage: "waveform.path.ecg")
                        }
                    }

                    Section {
                        Button("Forget Server", role: .destructive) {
                            confirmForget = true
                        }
                    }
                }
                .onAppear {
                    if focusReauth {
                        DispatchQueue.main.async {
                            withAnimation {
                                proxy.scrollTo(Self.reauthAnchor, anchor: .center)
                            }
                        }
                    }
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .confirmationDialog("Forget server?", isPresented: $confirmForget, titleVisibility: .visible) {
                Button("Forget server", role: .destructive) {
                    c.forgetServer()
                    dismiss()
                }
            } message: {
                Text("The phone forgets the server's key and its registration. On the same server it gets its registration back; on another server it needs a pre-auth key.")
            }
        }
    }
}
