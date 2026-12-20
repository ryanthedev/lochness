import LochnessShared
import SwiftUI

/// Dedicated Diagnostics screen: MagicDNS Resolve tester, live bridge metrics
/// (heap, goroutines, rebinds, wakes, utun, default interface), and Copy Debug Report.
struct DiagnosticsView: View {
    @ObservedObject var c: TunnelController
    var showDoneButton = false
    @Environment(\.dismiss) private var dismiss
    @State private var copiedReport = false

    var body: some View {
        Form {
            Section("MagicDNS Resolve") {
                TextField("name or name.suffix", text: $c.resolveName)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("Resolve") { c.resolve() }
                    .disabled(c.resolveName.trimmingCharacters(in: .whitespaces).isEmpty)
                if let result = c.resolveResult {
                    Text(result)
                        .font(.footnote.monospaced())
                        .textSelection(.enabled)
                }
            }

            Section("Bridge Diagnostics") {
                if let m = c.bridgeMetrics {
                    metricRow("State", m.backendState)
                    metricRow("Registered", m.registered ? "Yes" : "No")
                    metricRow("Go Heap", m.heapFormatted)
                    metricRow("Goroutines", "\(m.goroutines)")
                    metricRow("Rebinds", "\(m.rebinds)")
                    metricRow("Wakes", "\(m.wakes)")
                    metricRow("Last Wake Gap", m.lastWakeGapText)
                    metricRow("Link Changes", "\(m.linkChanges)")
                    metricRow("utun", m.utunName)
                    metricRow("Default Interface", m.defaultInterface)
                    metricRow("Control Live", m.controlLive ? "Yes" : "No")
                    metricRow("FD Scan", "\(m.fdScanText) (\(m.fdChanges) changes)")
                    if m.noPeerDropped > 0 {
                        metricRow("No-Peer Dropped", "\(m.noPeerDropped)")
                    }
                } else {
                    Text("No live tunnel metrics yet. Connect to inspect bridge diagnostics.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                if let raw = c.diagnostics {
                    Text(raw)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }

            Section {
                Button {
                    c.copyDebugReport()
                    copiedReport = true
                    Task {
                        try? await Task.sleep(nanoseconds: 2_000_000_000)
                        copiedReport = false
                    }
                } label: {
                    HStack {
                        Label(
                            copiedReport ? "Copied Debug Report" : "Copy Debug Report",
                            systemImage: copiedReport ? "checkmark.circle.fill" : "doc.on.doc"
                        )
                        Spacer()
                    }
                }
            } footer: {
                Text("Copies redacted status, peers, bridge metrics, and persisted tunnel.log to the clipboard.")
            }
        }
        .navigationTitle("Diagnostics")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if showDoneButton {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }

    private func metricRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
            Spacer()
            Text(value)
                .font(.footnote.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
    }
}
