import SafariServices
import SwiftUI

/// Presents an in-app Safari sheet for tailnet-only web portals (e.g. the
/// on-demand Exit Node Spawner at http://100.64.0.1:8090).
struct SafariView: UIViewControllerRepresentable {
    let url: URL

    func makeUIViewController(context: Context) -> SFSafariViewController {
        let vc = SFSafariViewController(url: url)
        vc.dismissButtonStyle = .done
        return vc
    }

    func updateUIViewController(_ uiViewController: SFSafariViewController, context: Context) {}
}
