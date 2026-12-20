import Foundation

/// Validation for the optional tailnet Exit Node Spawner portal URL shown in
/// the iOS app. Empty hides the portal button.
public enum ExitPortalURL {
    public static let defaultURL = ""

    /// Returns a validated http/https URL with a non-empty host, or nil when
    /// blank or malformed.
    public static func parse(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let comps = URLComponents(string: trimmed),
              let scheme = comps.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = comps.host, !host.isEmpty else {
            return nil
        }
        return comps.url
    }
}
