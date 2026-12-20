import Foundation

/// Deletes the app's pre-auth key (lochness.authkey) from the Keychain once
/// the node holds a registration, after a first registration and after a
/// granted re-authentication alike (docs/ios.md M-7.3, M-9.4). One per
/// tunnel start, holding the value that start read: it deletes the item
/// only while it still holds that value, so a key the app stored since
/// (Re-authenticate) is never deleted by an older start. A refused key
/// (NeedsAuthKey, no registration) and a start that failed before one stay
/// in the Keychain, so the next start can use them. The key is never logged.
public final class AuthKeyDrop {
    private let store: KeychainStore
    private let log: LogFunc
    private var read: Data?

    public var stored: Bool { read != nil }

    public init(store: KeychainStore, read: Data?, log: @escaping LogFunc) {
        (self.store, self.read, self.log) = (store, read, log)
    }

    public func note(_ s: NodeStatus) {
        guard let read, s.isRegistered else { return }
        do {
            guard case .found(let now) = try store.get(KeychainStore.authKeyItem), now == read else {
                self.read = nil
                log("registered; the pre-auth key in the Keychain is not the one this start read, so it is kept")
                return
            }
            try store.delete(KeychainStore.authKeyItem)
            self.read = nil
            log("registered: pre-auth key deleted from the Keychain")
        } catch {
            log("registered, but the pre-auth key could not be deleted: \(error.localizedDescription)")
        }
    }
}
