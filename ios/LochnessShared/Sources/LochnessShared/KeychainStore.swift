import Foundation
import Security

/// The Security calls KeychainStore makes (a protocol, so tests fake it).
public protocol KeychainAPI {
    func add(_ query: [String: Any]) -> OSStatus
    func copyMatching(_ query: [String: Any]) -> (OSStatus, Data?)
    func delete(_ query: [String: Any]) -> OSStatus
    func update(_ query: [String: Any], _ attributes: [String: Any]) -> OSStatus
}

/// SecItem* on the real Keychain.
public struct SystemKeychain: KeychainAPI {
    public init() {}
    public func add(_ query: [String: Any]) -> OSStatus { SecItemAdd(query as CFDictionary, nil) }
    public func copyMatching(_ query: [String: Any]) -> (OSStatus, Data?) {
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        return (status, out as? Data)
    }
    public func delete(_ query: [String: Any]) -> OSStatus { SecItemDelete(query as CFDictionary) }
    public func update(_ query: [String: Any], _ attributes: [String: Any]) -> OSStatus {
        SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    }
}

/// Info.plist keys both targets carry (project.yml: $(APP_GROUP_ID) and
/// $(APP_BUNDLE_ID)), so the app and the extension use one Keychain
/// service and access group and one App Group container.
public enum InfoKeys {
    public static let appGroupID = "LochnessAppGroupID"
    public static let keychainService = "LochnessKeychainService"

    /// The two values from an Info.plist dictionary; a missing, empty or
    /// unexpanded "$(...)" value is an error.
    public static func values(_ info: [String: Any]?) throws -> (appGroupID: String, keychainService: String) {
        func get(_ key: String) throws -> String {
            guard let v = info?[key] as? String, !v.isEmpty, !v.contains("$(") else {
                throw LochnessError.invalidInput("Info.plist has no usable \(key) (\(String(describing: info?[key])))")
            }
            return v
        }
        return (try get(appGroupID), try get(keychainService))
    }
}

/// Generic-password items under one service in the shared access group,
/// readable after first unlock (wireguard-apple Keychain.swift). Item
/// names: lochness.authkey (the app's), lochness.machine, lochness.node and
/// lochness.node.next while a node key rotation is staged (Go's
/// keychainid). Values are never logged.
public struct KeychainStore {
    public static let authKeyItem = "lochness.authkey"
    public static let machineKeyItem = "lochness.machine"
    public static let nodeKeyItem = "lochness.node"
    public static let nodeNextItem = "lochness.node.next"

    public enum GetResult: Equatable {
        case found(Data)
        case notFound
    }

    public enum PutResult: Equatable {
        case stored
        case exists
    }

    public let service: String
    public let accessGroup: String
    let api: KeychainAPI

    public init(service: String, accessGroup: String, api: KeychainAPI = SystemKeychain()) {
        (self.service, self.accessGroup, self.api) = (service, accessGroup, api)
    }

    /// The store an Info.plist names (the target's own Bundle.main).
    public init(info: [String: Any]?, api: KeychainAPI = SystemKeychain()) throws {
        let v = try InfoKeys.values(info)
        self.init(service: v.keychainService, accessGroup: v.appGroupID, api: api)
    }

    func base(_ name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: name,
         kSecAttrAccessGroup as String: accessGroup]
    }

    /// The item's value; notFound only for errSecItemNotFound, every other
    /// status (a locked device, say) is an error.
    public func get(_ name: String) throws -> GetResult {
        var q = base(name)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        let (status, data) = api.copyMatching(q)
        switch status {
        case errSecSuccess:
            guard let data else { throw LochnessError.keychain("Keychain item \(name) has no data", status) }
            return .found(data)
        case errSecItemNotFound:
            return .notFound
        default:
            throw LochnessError.keychain("Keychain read of \(name) failed", status)
        }
    }

    /// Stores value unless the item exists (errSecDuplicateItem -> exists).
    public func put(_ name: String, _ value: Data) throws -> PutResult {
        var q = base(name)
        q[kSecValueData as String] = value
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        switch api.add(q) {
        case errSecSuccess: return .stored
        case errSecDuplicateItem: return .exists
        case let status: throw LochnessError.keychain("Keychain write of \(name) failed", status)
        }
    }

    /// Deletes the item; a missing item is not an error.
    public func delete(_ name: String) throws {
        let status = api.delete(base(name))
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw LochnessError.keychain("Keychain delete of \(name) failed", status)
        }
    }

    /// Stores value in place of any existing item (the app's pre-auth key,
    /// Go's secret_replace of lochness.node). An existing item is updated in
    /// place (SecItemUpdate), never deleted first, so a crash leaves the old
    /// value or the new one; a missing item is added.
    public func replace(_ name: String, _ value: Data) throws {
        let attrs: [String: Any] = [kSecValueData as String: value]
        for _ in 0..<2 {  // the second round only after losing an add race
            switch api.update(base(name), attrs) {
            case errSecSuccess: return
            case errSecItemNotFound:
                if try put(name, value) == .stored { return }
            case let status: throw LochnessError.keychain("Keychain update of \(name) failed", status)
            }
        }
        throw LochnessError.keychain("Keychain item \(name) kept appearing and vanishing while being replaced", errSecDuplicateItem)
    }
}

/// The C ABI's secret_get / secret_put results (lochness_types.h): get sets
/// found 1 / 0 / < 0; put returns 0 stored, 1 exists, < 0 error.
public enum SecretABI {
    public static func get(_ store: KeychainStore, _ name: String, log: LogFunc) -> (value: Data?, found: Int32) {
        do {
            switch try store.get(name) {
            case .found(let d): return (d, 1)
            case .notFound: return (nil, 0)
            }
        } catch {
            log("secret_get \(name): \(error.localizedDescription)")
            return (nil, -1)
        }
    }

    /// secret_get's whole answer for item name: a malloc'd NUL-terminated
    /// copy with found 1, or nil with found 0 (no such item) or -1 (no store,
    /// a Keychain error, or a failed allocation; each logged by item name
    /// only). Go copies the value out, zeroes and frees it (and refuses a
    /// value holding a NUL byte). Swift's own copies cannot be wiped reliably
    /// (Data is copy-on-write), so none is attempted. `alloc` is malloc;
    /// tests pass a failing one.
    public static func answer(_ store: KeychainStore?, _ name: String, log: LogFunc,
                              alloc: (Int) -> UnsafeMutableRawPointer? = { malloc($0) }) -> (value: UnsafeMutablePointer<CChar>?, found: Int32) {
        guard let store else {
            log("secret_get \(name): no Keychain store")
            return (nil, -1)
        }
        let r = get(store, name, log: log)
        guard let value = r.value else { return (nil, r.found) }
        guard let raw = alloc(value.count + 1) else {
            log("secret_get \(name): could not allocate \(value.count + 1) bytes")
            return (nil, -1)
        }
        let out = raw.assumingMemoryBound(to: CChar.self)
        value.withUnsafeBytes { if let base = $0.baseAddress { memcpy(out, base, $0.count) } }
        out[value.count] = 0
        return (out, 1)
    }

    /// secret_replace: 0 stored, -1 error (logged by item name only).
    public static func replace(_ store: KeychainStore, _ name: String, _ value: Data, log: LogFunc) -> Int32 {
        do {
            try store.replace(name, value)
            return 0
        } catch {
            log("secret_replace \(name): \(error.localizedDescription)")
            return -1
        }
    }

    /// secret_delete: 0 deleted or no such item, -1 error (logged).
    public static func delete(_ store: KeychainStore, _ name: String, log: LogFunc) -> Int32 {
        do {
            try store.delete(name)
            return 0
        } catch {
            log("secret_delete \(name): \(error.localizedDescription)")
            return -1
        }
    }

    public static func put(_ store: KeychainStore, _ name: String, _ value: Data, log: LogFunc) -> Int32 {
        do {
            return try store.put(name, value) == .stored ? 0 : 1
        } catch {
            log("secret_put \(name): \(error.localizedDescription)")
            return -1
        }
    }
}
