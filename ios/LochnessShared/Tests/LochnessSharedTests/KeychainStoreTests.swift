import Security
import XCTest
@testable import LochnessShared

final class KeychainStoreTests: XCTestCase {
    private let fake = FakeKeychain()
    private lazy var store = KeychainStore(service: "com.example.lochness", accessGroup: "group.com.example.lochness", api: fake)

    func test_DW_6_1_DuplicateMapsToExists() throws {
        XCTAssertEqual(try store.put(KeychainStore.machineKeyItem, json("a")), .stored)
        XCTAssertEqual(try store.put(KeychainStore.machineKeyItem, json("b")), .exists)
        XCTAssertEqual(try store.get(KeychainStore.machineKeyItem), .found(json("a")), "the first writer's value stays")
        XCTAssertEqual(SecretABI.put(store, KeychainStore.machineKeyItem, json("c"), log: { _ in }), 1, "secret_put: 1 = exists")
        XCTAssertEqual(SecretABI.put(store, KeychainStore.nodeKeyItem, json("n"), log: { _ in }), 0)
    }

    func test_DW_6_1_QueryAttributes() throws {
        _ = try store.put(KeychainStore.authKeyItem, json("k"))
        let q = try XCTUnwrap(fake.queries.last)
        XCTAssertEqual(q[kSecClass as String] as? String, kSecClassGenericPassword as String)
        XCTAssertEqual(q[kSecAttrService as String] as? String, "com.example.lochness")
        XCTAssertEqual(q[kSecAttrAccessGroup as String] as? String, "group.com.example.lochness")
        XCTAssertEqual(q[kSecAttrAccount as String] as? String, "lochness.authkey")
        XCTAssertEqual(q[kSecAttrAccessible as String] as? String, kSecAttrAccessibleAfterFirstUnlock as String)
    }

    /// The app's and the extension's Info.plists (the tracked files) name the
    /// same service and access group, so the extension reads what the app wrote.
    func test_DW_6_1_AppAndExtensionShareServiceAndGroup() throws {
        let ios = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../..").standardized
        func plist(_ p: String) throws -> [String: Any] {
            let d = try Data(contentsOf: ios.appendingPathComponent(p))
            return try XCTUnwrap(PropertyListSerialization.propertyList(from: d, format: nil) as? [String: Any])
        }
        let app = try plist("App/Info.plist"), ext = try plist("Tunnel/Info.plist")
        for key in [InfoKeys.appGroupID, InfoKeys.keychainService] {
            XCTAssertNotNil(app[key] as? String, key)
            XCTAssertEqual(app[key] as? String, ext[key] as? String, key)
        }
        XCTAssertEqual(app[InfoKeys.appGroupID] as? String, "$(APP_GROUP_ID)")
        XCTAssertEqual(app[InfoKeys.keychainService] as? String, "$(APP_BUNDLE_ID)", "not the extension's own bundle id")
        // As built: Xcode expands the variables with the same values in both targets.
        func expand(_ d: [String: Any]) -> [String: Any] {
            d.mapValues { v in (v as? String).map { $0.replacingOccurrences(of: "$(APP_GROUP_ID)", with: "group.x.y").replacingOccurrences(of: "$(APP_BUNDLE_ID)", with: "x.y") } ?? v }
        }
        let a = try KeychainStore(info: expand(app), api: fake), e = try KeychainStore(info: expand(ext), api: fake)
        XCTAssertEqual(a.service, e.service)
        XCTAssertEqual(a.accessGroup, e.accessGroup)
        XCTAssertEqual(a.service, "x.y")
        XCTAssertEqual(a.accessGroup, "group.x.y")
        _ = try a.put(KeychainStore.authKeyItem, json("k"))
        XCTAssertEqual(try e.get(KeychainStore.authKeyItem), .found(json("k")))
    }

    func testInfoKeysRefuseMissingOrUnexpanded() {
        XCTAssertThrowsError(try KeychainStore(info: nil))
        XCTAssertThrowsError(try KeychainStore(info: [InfoKeys.appGroupID: "g"]))
        XCTAssertThrowsError(try KeychainStore(info: [InfoKeys.appGroupID: "g", InfoKeys.keychainService: ""]))
        XCTAssertThrowsError(try KeychainStore(info: [InfoKeys.appGroupID: "$(APP_GROUP_ID)", InfoKeys.keychainService: "s"]))
    }

    func testGetNotFoundAndErrors() throws {
        XCTAssertEqual(try store.get("missing"), .notFound)
        XCTAssertEqual(SecretABI.get(store, "missing", log: { _ in }).found, 0)
        fake.forceStatus = errSecInteractionNotAllowed  // locked device
        XCTAssertThrowsError(try store.get("x")) {
            XCTAssertEqual($0.localizedDescription, "Keychain read of x failed (OSStatus \(errSecInteractionNotAllowed))")
        }
        let log = LogSink()
        let r = SecretABI.get(store, "x", log: log.f)
        XCTAssertNil(r.value)
        XCTAssertEqual(r.found, -1, "an error, never 'not found'")
        XCTAssertEqual(log.lines, ["secret_get x: Keychain read of x failed (OSStatus \(errSecInteractionNotAllowed))"])
        XCTAssertEqual(SecretABI.put(store, "x", json("v"), log: log.f), -1)
        XCTAssertThrowsError(try store.delete("x"))
    }

    func testFoundWithoutData() {
        final class NoData: KeychainAPI {
            func add(_ q: [String: Any]) -> OSStatus { errSecSuccess }
            func copyMatching(_ q: [String: Any]) -> (OSStatus, Data?) { (errSecSuccess, nil) }
            func delete(_ q: [String: Any]) -> OSStatus { errSecSuccess }
            func update(_ q: [String: Any], _ a: [String: Any]) -> OSStatus { errSecSuccess }
        }
        XCTAssertThrowsError(try KeychainStore(service: "s", accessGroup: "g", api: NoData()).get("x"))
    }

    func testSecretABIFound() {
        _ = try? store.put("n", json("value"))
        let r = SecretABI.get(store, "n", log: { _ in })
        XCTAssertEqual(r.found, 1)
        XCTAssertEqual(r.value, json("value"))
    }

    func testReplaceAndDelete() throws {
        try store.replace(KeychainStore.authKeyItem, json("old"))
        try store.replace(KeychainStore.authKeyItem, json("new"))
        XCTAssertEqual(try store.get(KeychainStore.authKeyItem), .found(json("new")))
        try store.delete(KeychainStore.authKeyItem)
        try store.delete(KeychainStore.authKeyItem)  // missing is fine
        XCTAssertEqual(try store.get(KeychainStore.authKeyItem), .notFound)
    }

    func testReplaceRace() {
        final class Racy: KeychainAPI {
            func add(_ q: [String: Any]) -> OSStatus { errSecDuplicateItem }
            func copyMatching(_ q: [String: Any]) -> (OSStatus, Data?) { (errSecItemNotFound, nil) }
            func delete(_ q: [String: Any]) -> OSStatus { errSecSuccess }
            // The item vanishes before every update and reappears before every add.
            func update(_ q: [String: Any], _ a: [String: Any]) -> OSStatus { errSecItemNotFound }
        }
        XCTAssertThrowsError(try KeychainStore(service: "s", accessGroup: "g", api: Racy()).replace("x", json("v")))
    }

    // secret_get's C answer (SecretABI.answer).

    func testSecretAnswerFoundIsNULTerminatedCopy() throws {
        _ = try store.put("n", json("value"))
        let r = SecretABI.answer(store, "n", log: { _ in })
        XCTAssertEqual(r.found, 1)
        let p = try XCTUnwrap(r.value)
        defer { free(p) }
        XCTAssertEqual(strlen(p), 5)
        XCTAssertEqual(String(cString: p), "value")
    }

    func testSecretAnswerNotFound() {
        let r = SecretABI.answer(store, "missing", log: { _ in })
        XCTAssertNil(r.value)
        XCTAssertEqual(r.found, 0)
    }

    func testSecretAnswerKeychainErrorIsMinusOne() {
        fake.forceStatus = errSecInteractionNotAllowed
        let r = SecretABI.answer(store, "x", log: { _ in })
        XCTAssertNil(r.value)
        XCTAssertEqual(r.found, -1)
    }

    func testSecretAnswerNoStoreIsMinusOne() {
        let log = LogSink()
        let r = SecretABI.answer(nil, "lochness.machine", log: log.f)
        XCTAssertNil(r.value)
        XCTAssertEqual(r.found, -1, "an error, never 'not found'")
        XCTAssertEqual(log.lines, ["secret_get lochness.machine: no Keychain store"])
    }

    func testSecretAnswerAllocationFailureIsMinusOneAndLogsNoValue() throws {
        _ = try store.put("n", json("s3cret"))
        let log = LogSink()
        var asked: [Int] = []
        let r = SecretABI.answer(store, "n", log: log.f, alloc: { asked.append($0); return nil })
        XCTAssertNil(r.value)
        XCTAssertEqual(r.found, -1, "found is not left at 1 without a value")
        XCTAssertEqual(asked, [7], "the value's length plus the NUL")
        XCTAssertEqual(log.lines, ["secret_get n: could not allocate 7 bytes"])
        XCTAssertFalse(log.lines.joined().contains("s3cret"))
    }

    func testSecretAnswerEmptyValue() throws {
        _ = try store.put("e", Data())
        let r = SecretABI.answer(store, "e", log: { _ in })
        XCTAssertEqual(r.found, 1)
        let p = try XCTUnwrap(r.value)
        defer { free(p) }
        XCTAssertEqual(p[0], 0)
    }

    // DW-1.9: secret_replace updates lochness.node in place (never a delete
    // first) and adds a missing item; secret_delete of a missing item is 0.
    func test_P3_DW_1_9_ReplaceUpdatesInPlace() throws {
        _ = try store.put(KeychainStore.nodeKeyItem, json("old"))
        let deletes = fake.queries.count
        XCTAssertEqual(SecretABI.replace(store, KeychainStore.nodeKeyItem, json("new"), log: { _ in }), 0)
        XCTAssertEqual(try store.get(KeychainStore.nodeKeyItem), .found(json("new")))
        XCTAssertEqual(fake.updates, 1)
        XCTAssertEqual(fake.queries.count, deletes + 2, "one update, then the get; no delete")
        XCTAssertEqual(SecretABI.replace(store, KeychainStore.nodeNextItem, json("next"), log: { _ in }), 0)
        XCTAssertEqual(try store.get(KeychainStore.nodeNextItem), .found(json("next")), "a missing item is added")
        XCTAssertEqual(SecretABI.delete(store, KeychainStore.nodeNextItem, log: { _ in }), 0)
        XCTAssertEqual(SecretABI.delete(store, KeychainStore.nodeNextItem, log: { _ in }), 0, "a missing item is no error")
        XCTAssertEqual(try store.get(KeychainStore.nodeNextItem), .notFound)
    }

    func test_P3_DW_1_9_ReplaceAndDeleteErrorsAreMinusOne() {
        fake.forceStatus = errSecInteractionNotAllowed
        var logs: [String] = []
        XCTAssertEqual(SecretABI.replace(store, KeychainStore.nodeKeyItem, json("secret-value"), log: { logs.append($0) }), -1)
        XCTAssertEqual(SecretABI.delete(store, KeychainStore.nodeNextItem, log: { logs.append($0) }), -1)
        XCTAssertEqual(logs.count, 2)
        XCTAssertTrue(logs[0].hasPrefix("secret_replace lochness.node:"))
        XCTAssertTrue(logs[1].hasPrefix("secret_delete lochness.node.next:"))
        XCTAssertFalse(logs.joined().contains("secret-value"), "values are never logged")
    }

    // An add race lost after the update found nothing: the second update wins.
    func testReplaceLostAddRaceUpdatesAgain() throws {
        final class Late: KeychainAPI {
            var updates = 0
            func add(_ q: [String: Any]) -> OSStatus { errSecDuplicateItem }
            func copyMatching(_ q: [String: Any]) -> (OSStatus, Data?) { (errSecItemNotFound, nil) }
            func delete(_ q: [String: Any]) -> OSStatus { errSecSuccess }
            func update(_ q: [String: Any], _ a: [String: Any]) -> OSStatus {
                updates += 1
                return updates == 1 ? errSecItemNotFound : errSecSuccess
            }
        }
        let api = Late()
        try KeychainStore(service: "s", accessGroup: "g", api: api).replace("x", json("v"))
        XCTAssertEqual(api.updates, 2)
    }
}
