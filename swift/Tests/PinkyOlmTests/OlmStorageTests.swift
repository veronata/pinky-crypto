// SPDX-License-Identifier: Apache-2.0
import Foundation
import Security
import XCTest
@testable import PinkyOlm

/// Olm state never leaves the phone: not in iCloud/iTunes backup, not in iCloud Keychain, not in the
/// chat backup or the account KeyBundle (design §7, OLM-V1-SPEC §6).
final class OlmStorageTests: XCTestCase {
    private var dir: URL!

    override func setUp() {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("olm-store-\(UUID())")
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: dir)
    }

    func testFileStoreIsExcludedFromBackupAndEncrypted() throws {
        let store = FileOlmStore(directory: dir, keys: FixedDeviceKey(Data(repeating: 1, count: 32)))
        let c = try OlmChannel(pairingId: "pairing-xyz", role: .bloom, store: store, outer: FakeOuter(k: kTest))
        let url = store.fileURL(pairingId: "pairing-xyz")
        XCTAssertEqual(try dir.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
        XCTAssertEqual(try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)

        // Written again (atomic replace makes a new file): still excluded.
        c.partnerCapabilities([OlmWire.capability])
        XCTAssertEqual(try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)

        // Nothing readable in the file: not the pairing id, not the pickle, not the record's keys.
        let bytes = try Data(contentsOf: url)
        for needle in ["pairing-xyz", c.record.account, "olmOnly", "advertised", c.record.fk] {
            XCTAssertNil(bytes.range(of: Data(needle.utf8)), needle)
        }
        XCTAssertFalse(url.lastPathComponent.contains("pairing-xyz"))

        // Same device key: reads back. Another device's key: unreadable.
        XCTAssertEqual(try store.load(pairingId: "pairing-xyz"), c.record)
        let other = FileOlmStore(directory: dir, keys: FixedDeviceKey(Data(repeating: 2, count: 32)))
        XCTAssertThrowsError(try other.load(pairingId: "pairing-xyz"))
    }

    func testARecordMovedToAnotherPairingDoesNotOpen() throws {
        let store = FileOlmStore(directory: dir, keys: FixedDeviceKey(Data(repeating: 1, count: 32)))
        _ = try OlmChannel(pairingId: "a", role: .bond, store: store, outer: FakeOuter(k: kTest))
        try FileManager.default.copyItem(at: store.fileURL(pairingId: "a"), to: store.fileURL(pairingId: "b"))
        XCTAssertThrowsError(try store.load(pairingId: "b"))
    }

    func testUnpairDeletesEveryRecord() throws {
        let store = FileOlmStore(directory: dir, keys: FixedDeviceKey(Data(repeating: 1, count: 32)))
        _ = try OlmChannel(pairingId: "a", role: .bond, store: store, outer: FakeOuter(k: kTest))
        _ = try OlmChannel(pairingId: "b", role: .bond, store: store, outer: FakeOuter(k: kTest))
        OlmChannel.forgetAll(store: store)
        XCTAssertNil(try store.load(pairingId: "a"))
        XCTAssertNil(try store.load(pairingId: "b"))
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasPrefix("olm-") }.isEmpty)
    }

    /// Found in a two-phone test: the record was back on disk right after "Disconnect" (a channel still in
    /// use wrote it again). A closed channel never writes.
    func testAClosedChannelNeverWritesItsRecordAgain() throws {
        let store = FileOlmStore(directory: dir, keys: FixedDeviceKey(Data(repeating: 1, count: 32)))
        let c = try OlmChannel(pairingId: "a", role: .bloom, store: store, outer: FakeOuter(k: kTest))
        c.close()
        OlmChannel.forgetAll(store: store)
        c.partnerCapabilities([OlmWire.capability])
        _ = c.takeControl()
        _ = c.seal(type: "chat", plaintext: Data("x".utf8))
        XCTAssertNil(try store.load(pairingId: "a"))
        XCTAssertTrue(try FileManager.default.contentsOfDirectory(atPath: dir.path).filter { $0.hasPrefix("olm-") }.isEmpty)
    }

    func testTheDeviceKeyIsThisDeviceOnlyAndNeverSynced() {
        let key = KeychainDeviceKey(service: "com.pinkybloom.keychain", accessGroup: "G.com.pinkybloom.app.shared")
        let add = key.addAttributes(secret: Data(repeating: 0, count: 32))
        XCTAssertEqual(add[kSecAttrAccessible as String] as! CFString, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)
        XCTAssertEqual(add[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertEqual(key.baseQuery()[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertEqual(add[kSecAttrAccessGroup as String] as? String, "G.com.pinkybloom.app.shared")
    }

    func testTheExtensionOpensTheStoreWithoutCreatingAKey() {
        struct NoKey: OlmDeviceKeyProvider {
            func deviceKey(create: Bool) throws -> Data {
                if create { XCTFail("the extension must not create the device key") }
                throw OlmStoreError.noDeviceKey
            }
        }
        let reader = FileOlmStore(directory: dir, keys: NoKey(), createKey: false)
        XCTAssertEqual(OlmPeek.open(reader: reader, pairingId: "p", type: "chat",
                                    opened: OlmWire.encodeFrame(.init(messageType: 1, sessionId: "s", body: Data([1])))),
                       .generic)
    }
}
