// SPDX-License-Identifier: Apache-2.0
import Foundation
import Security
import XCTest
@testable import PinkyOlm

/// A Keychain the test controls: one item, and the status every read returns.
final class FakeKeychain: KeychainItemOps, @unchecked Sendable {
    private let lock = NSLock()
    private var _stored: Data?
    private var _readStatus: OSStatus = errSecSuccess
    private var _adds = 0
    private var _deletes = 0
    /// What `add` returns when the read said there is no item (nil: store it, errSecSuccess).
    var addStatus: OSStatus?

    var stored: Data? { get { lock.withLock { _stored } } set { lock.withLock { _stored = newValue } } }
    /// errSecSuccess: the item (or errSecItemNotFound when there is none). Anything else: returned as is.
    var readStatus: OSStatus { get { lock.withLock { _readStatus } } set { lock.withLock { _readStatus = newValue } } }
    var adds: Int { lock.withLock { _adds } }
    var deletes: Int { lock.withLock { _deletes } }

    func copy(_ query: [String: Any]) -> (OSStatus, Data?) {
        lock.withLock {
            guard _readStatus == errSecSuccess else { return (_readStatus, nil) }
            guard let s = _stored else { return (errSecItemNotFound, nil) }
            return (errSecSuccess, s)
        }
    }

    func add(_ attributes: [String: Any]) -> OSStatus {
        lock.withLock {
            _adds += 1
            if let addStatus { return addStatus }
            if _stored != nil { return errSecDuplicateItem }
            _stored = attributes[kSecValueData as String] as? Data
            return errSecSuccess
        }
    }

    func delete(_ query: [String: Any]) -> OSStatus {
        lock.withLock {
            _deletes += 1
            _stored = nil
            return errSecSuccess
        }
    }
}

/// The device key is made ONLY when the Keychain says there is none. Every other read failure leaves
/// the key, the records and the pickles alone, and Olm comes back when the key reads again
/// (review 2026-12-20: any failed read used to delete and replace the key).
final class OlmDeviceKeyTests: XCTestCase {
    private var dir: URL!

    /// Transient: locked before first unlock / push-woken launch, auth failed, daemon gone, IO.
    static let transient: [OSStatus] = [errSecInteractionNotAllowed, errSecAuthFailed, errSecNotAvailable,
                                        errSecIO, errSecInternalComponent, errSecMissingEntitlement, -1]

    override func setUp() {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("olm-devkey-\(UUID())")
    }

    override func tearDown() {
        try? FileManager.default.removeItem(at: dir)
    }

    private func key(_ kc: FakeKeychain) -> KeychainDeviceKey {
        KeychainDeviceKey(service: "test.olm", accessGroup: nil, ops: kc)
    }

    func testATransientReadFailureNeverReplacesTheKey() throws {
        let kc = FakeKeychain()
        let original = Data(repeating: 7, count: 32)
        kc.stored = original
        for status in Self.transient {
            kc.readStatus = status
            for create in [true, false] {
                XCTAssertThrowsError(try key(kc).deviceKey(create: create), "\(status)") {
                    XCTAssertEqual($0 as? OlmStoreError, .keyUnavailable, "\(status)")
                }
            }
            XCTAssertEqual(kc.stored, original, "\(status)")
            XCTAssertEqual(kc.adds, 0, "\(status)")
            XCTAssertEqual(kc.deletes, 0, "\(status)")
        }
        kc.readStatus = errSecSuccess
        XCTAssertEqual(try key(kc).deviceKey(create: true), original)
    }

    func testAKeyIsMadeOnlyWhenThereIsNone() throws {
        let kc = FakeKeychain()
        XCTAssertThrowsError(try key(kc).deviceKey(create: false)) {
            XCTAssertEqual($0 as? OlmStoreError, .noDeviceKey)
        }
        XCTAssertEqual(kc.adds, 0)
        let made = try key(kc).deviceKey(create: true)
        XCTAssertEqual(made.count, 32)
        XCTAssertEqual(kc.stored, made)
        XCTAssertEqual(kc.deletes, 0, "nothing is deleted to make a key")
        XCTAssertEqual(try key(kc).deviceKey(create: true), made, "and it is the one used after")
        XCTAssertEqual(kc.adds, 1)
    }

    func testAKeyAddedInBetweenIsUsedNotOverwritten() throws {
        let kc = FakeKeychain()
        kc.addStatus = errSecDuplicateItem
        // The read says none; by the add, another path has stored one.
        final class Racing: KeychainItemOps, @unchecked Sendable {
            let inner: FakeKeychain
            var reads = 0
            let theirs = Data(repeating: 5, count: 32)
            init(_ inner: FakeKeychain) { self.inner = inner }
            func copy(_ q: [String: Any]) -> (OSStatus, Data?) {
                reads += 1
                return reads == 1 ? (errSecItemNotFound, nil) : (errSecSuccess, theirs)
            }
            func add(_ a: [String: Any]) -> OSStatus { inner.add(a) }
            func delete(_ q: [String: Any]) -> OSStatus { inner.delete(q) }
        }
        let racing = Racing(kc)
        let k = KeychainDeviceKey(service: "test.olm", accessGroup: nil, ops: racing)
        XCTAssertEqual(try k.deviceKey(create: true), racing.theirs)
        XCTAssertEqual(kc.deletes, 0)
    }

    func testAFailedAddThrowsUnavailableAndDeletesNothing() {
        let kc = FakeKeychain()
        kc.addStatus = errSecInteractionNotAllowed
        XCTAssertThrowsError(try key(kc).deviceKey(create: true)) {
            XCTAssertEqual($0 as? OlmStoreError, .keyUnavailable)
        }
        XCTAssertEqual(kc.deletes, 0)
    }

    /// Real corruption: an item that is not a 32-byte key can never open anything, so it is replaced
    /// and the records under it reset through the protocol (testAnUnreadableRecordStartsANewIdentity...).
    func testAMalformedItemIsReplaced() throws {
        let kc = FakeKeychain()
        kc.stored = Data(repeating: 1, count: 5)
        XCTAssertThrowsError(try key(kc).deviceKey(create: false))
        XCTAssertEqual(kc.stored?.count, 5, "the extension never replaces it")
        let made = try key(kc).deviceKey(create: true)
        XCTAssertEqual(made.count, 32)
        XCTAssertEqual(kc.stored, made)
    }

    /// End to end: a couple with a live session; bond's key cannot be read (each transient status) when
    /// a message arrives. Nothing is replaced, the record bytes do not change, and after the "unlock"
    /// the same session opens the message.
    func testPicklesAndTheSessionSurviveAnUnreadableKey() throws {
        let kc = FakeKeychain()
        let store = FileOlmStore(directory: dir, keys: key(kc))
        let bloom = try Phone(.bloom, k: kTest)
        let bond = try Phone(.bond, k: kTest)
        bond.channel = try OlmChannel(pairingId: bond.pairingId, role: .bond, store: store, outer: bond.outer, now: { 1_000 })
        let relay = Relay()
        bloom.channel.partnerCapabilities([OlmWire.capability])
        bond.channel.partnerCapabilities([OlmWire.capability])
        relay.settle(bloom, bond)
        _ = relay.deliver(bond)
        relay.sendText(bond, "hi")
        XCTAssertEqual(texts(relay.deliver(bloom)), ["hi"])

        let theKey = try XCTUnwrap(kc.stored)
        let sid = try XCTUnwrap(bond.channel.record.sid)
        let ik = bond.channel.identityKey
        let url = store.fileURL(pairingId: bond.pairingId)
        let bytes = try Data(contentsOf: url)
        relay.sendText(bloom, "while locked")

        for status in Self.transient {
            kc.readStatus = status
            XCTAssertThrowsError(try OlmChannel(pairingId: bond.pairingId, role: .bond, store: store, outer: bond.outer),
                                 "\(status)") { XCTAssertEqual($0 as? OlmStoreError, .keyUnavailable) }
            XCTAssertThrowsError(try store.load(pairingId: bond.pairingId)) {
                XCTAssertEqual($0 as? OlmStoreError, .keyUnavailable, "not 'corrupt': no new identity over it")
            }
            XCTAssertEqual(kc.stored, theKey, "\(status)")
            XCTAssertEqual(try Data(contentsOf: url), bytes, "\(status): the record was not rewritten")
        }
        XCTAssertEqual(kc.adds, 1, "only the first key, at pairing")
        XCTAssertEqual(kc.deletes, 0)

        // Unlocked: the next launch reads the same record, identity and session.
        kc.readStatus = errSecSuccess
        bond.channel = try OlmChannel(pairingId: bond.pairingId, role: .bond, store: store, outer: bond.outer)
        XCTAssertEqual(bond.channel.identityKey, ik)
        XCTAssertEqual(bond.channel.record.sid, sid)
        XCTAssertEqual(texts(relay.deliver(bond)), ["while locked"])
    }
}
