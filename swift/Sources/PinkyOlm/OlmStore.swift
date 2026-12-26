// SPDX-License-Identifier: Apache-2.0
//
// From the iOS apps (`OlmStore.swift`; in the store releases since PinkyBloom 1.45 / PinkyBond 1.32).

import CryptoKit
import Foundation
import Security

/// The per-pairing olm_v1 state as stored (spec/OLM-V1-SPEC.md §5). JSON keys are the same on
/// Android (`OlmRecord.kt`); pickles are vodozemac pickles encrypted under the store's pickle key.
public struct OlmRecord: Codable, Equatable, Sendable {
    public struct SentKeys: Codable, Equatable, Sendable {
        public var gen: Int64
        public var tier: OlmTier
        public var fk: String
        /// When it was queued (ms). An announcement the partner never answered goes again after
        /// `awaitRetryMs`: the server can refuse the send for good (a phone clock days off).
        public var at: Int64?
    }

    public struct Partner: Codable, Equatable, Sendable {
        public var ik: String
        public var sk: String
        public var fk: String
        public var gen: Int64
        public var tier: OlmTier
    }

    public var v: Int = 1
    public var pairingId: String
    public var role: String
    /// This phone's Olm account (pickle).
    public var account: String
    /// This account's generation: its creation time in ms. A newer identity has a larger one.
    public var gen: Int64
    /// The fallback key this phone publishes now (base64).
    public var fk: String
    /// What this phone last announced (nil: nothing yet).
    public var sent: SentKeys?
    /// The partner's identity, verified under the pairing key.
    public var partner: Partner?
    /// The partner advertises olm_v1.
    public var advertised: Bool = false
    /// Current session (pickle) and its id; the previous one stays for late messages.
    public var session: String?
    public var sid: String?
    public var prev: String?
    public var prevSid: String?
    /// STICKY. This phone had an Olm session in this pairing: content is never sealed outer-only again.
    public var olmOnly: Bool = false
    /// STICKY. The partner proved it has a session (an Olm message from it opened): outer-only content
    /// from it is refused.
    public var lock: Bool = false
    /// Bloom owes an `olm_start` for the current session.
    public var needStart: Bool = false
    /// Waiting for the partner to start a new session (since, ms; 0 = not waiting).
    public var awaitingSince: Int64 = 0
    /// Owed announcements: a reply to the partner's announcement; a request for a new session.
    public var oweReply: Bool = false
    public var oweReset: Bool = false
    /// Ids of sessions this phone replaced: a late message on one is stale, not a reason to repair.
    public var retired: [String] = []
    /// Short hashes of Olm bodies already opened (duplicates are dropped, not "broken").
    public var seen: [String] = []
    /// Notices for the chat ("partnerChanged"), taken by the app.
    public var notices: [String] = []
    /// Content Olm opened whose relay row is not marked delivered yet: the ratchet key is spent, so a
    /// row the app could not store (killed before its listener attached) opens again from here, never
    /// as a duplicate. Dropped by ``OlmChannel/delivered(rowIds:)``. Encrypted with the record, never
    /// backed up. Optional so a record written before it existed still reads.
    public var held: [HeldRow]?

    public struct HeldRow: Codable, Equatable, Sendable {
        public var id: String
        public var type: String
        /// The inner payload, base64.
        public var d: String
    }
}

/// Read-only access to the store. All the notification extension ever gets.
public protocol OlmRecordReader: Sendable {
    func load(pairingId: String) throws -> OlmRecord?
    /// 32-byte key the vodozemac pickles are encrypted with. Device-only.
    func pickleKey() throws -> Data
}

/// The app process's store. Only ``OlmChannel`` writes it (one writer).
public protocol OlmRecordStore: OlmRecordReader {
    func save(_ record: OlmRecord) throws
    func delete(pairingId: String) throws
    /// Every pairing's record (unpair: no pairing's state is worth keeping). The device key stays.
    func deleteAll() throws
}

public enum OlmStoreError: Error {
    /// There is no device key (and this store may not create one).
    case noDeviceKey
    /// The device key is there but cannot be read NOW: a locked phone before its first unlock, a
    /// push-woken launch, errSecAuthFailed, a keychain daemon hiccup. Never a reason to make a new
    /// key or a new identity: Olm stays "not ready" and the caller tries again later (the relay does
    /// on `protectedDataDidBecomeAvailable` and at the next launch).
    case keyUnavailable
    case corrupt
    case writeFailed
}

/// Where the 32-byte device secret comes from. The app: ``KeychainDeviceKey``.
public protocol OlmDeviceKeyProvider: Sendable {
    func deviceKey(create: Bool) throws -> Data
}

/// The three Keychain calls ``KeychainDeviceKey`` makes. A seam so tests can return any status
/// (errSecInteractionNotAllowed, errSecAuthFailed, ...) without a locked phone.
public protocol KeychainItemOps: Sendable {
    func copy(_ query: [String: Any]) -> (OSStatus, Data?)
    func add(_ attributes: [String: Any]) -> OSStatus
    func delete(_ query: [String: Any]) -> OSStatus
}

/// The real Keychain.
public struct SystemKeychainItemOps: KeychainItemOps {
    public init() {}
    public func copy(_ query: [String: Any]) -> (OSStatus, Data?) {
        var out: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &out)
        return (status, out as? Data)
    }
    public func add(_ attributes: [String: Any]) -> OSStatus { SecItemAdd(attributes as CFDictionary, nil) }
    public func delete(_ query: [String: Any]) -> OSStatus { SecItemDelete(query as CFDictionary) }
}

/// One 32-byte random secret in the Keychain: this device only, after first unlock, never synced,
/// in the app's shared access group so the notification extension can read it. Never in iCloud
/// Keychain, never restored to another device.
///
/// A key is made ONLY when the Keychain says there is none (`errSecItemNotFound`). Any other read
/// failure throws ``OlmStoreError/keyUnavailable`` and nothing is written. Until 2026-12-20 every
/// failed read made a new key (delete + add): one errSecInteractionNotAllowed on a push-woken launch
/// before the first unlock, and the couple's Olm sessions and the content held in the record were
/// unreadable for good.
public struct KeychainDeviceKey: OlmDeviceKeyProvider {
    public let service: String
    public let account: String
    public let accessGroup: String?
    let ops: KeychainItemOps

    public init(service: String, account: String = "olm-device-key-v1", accessGroup: String?) {
        self.init(service: service, account: account, accessGroup: accessGroup, ops: SystemKeychainItemOps())
    }

    /// Test seam: the same, with the Keychain calls injected.
    public init(service: String, account: String = "olm-device-key-v1", accessGroup: String?, ops: KeychainItemOps) {
        self.service = service
        self.account = account
        self.accessGroup = accessGroup
        self.ops = ops
    }

    /// The attributes every query and add uses. Tested: device-only, not synchronizable.
    public func baseQuery() -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        return q
    }

    public func addAttributes(secret: Data) -> [String: Any] {
        var q = baseQuery()
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        q[kSecValueData as String] = secret
        return q
    }

    private enum Read { case key(Data), notFound, malformed, unavailable(OSStatus) }

    private func read() -> Read {
        var q = baseQuery()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        let (status, data) = ops.copy(q)
        switch status {
        case errSecSuccess:
            guard let data else { return .unavailable(status) }
            return data.count == 32 ? .key(data) : .malformed
        case errSecItemNotFound:
            return .notFound
        default:
            return .unavailable(status)
        }
    }

    public func deviceKey(create: Bool) throws -> Data {
        switch read() {
        case .key(let d):
            return d
        case .unavailable:
            // Locked, auth failed, daemon busy: the key is probably there. Never replace it.
            throw OlmStoreError.keyUnavailable
        case .malformed:
            // An item that reads fine but is not 32 bytes was never written by this code: no record
            // or pickle can be opened with it, now or later. Replacing it is the only way back; the
            // records under it then read as corrupt and OlmChannel starts a new identity, which the
            // partner sees as one "phone changed" line and answers with a new session (OLM-V1-SPEC §4).
            guard create else { throw OlmStoreError.noDeviceKey }
            _ = ops.delete(baseQuery())
            return try make()
        case .notFound:
            guard create else { throw OlmStoreError.noDeviceKey }
            return try make()
        }
    }

    /// A new key, added without deleting anything (the read said there is none).
    private func make() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, 32, &bytes) == errSecSuccess else { throw OlmStoreError.keyUnavailable }
        let secret = Data(bytes)
        switch ops.add(addAttributes(secret: secret)) {
        case errSecSuccess:
            return secret
        case errSecDuplicateItem:
            // Made in between (another launch path): use that one, never overwrite it.
            if case .key(let d) = read() { return d }
            throw OlmStoreError.keyUnavailable
        default:
            throw OlmStoreError.keyUnavailable
        }
    }
}

/// Fixed key, tests only.
public struct FixedDeviceKey: OlmDeviceKeyProvider {
    let key: Data
    public init(_ key: Data) { self.key = key }
    public func deviceKey(create: Bool) throws -> Data { key }
}

/// Records as files, one per pairing, AES-GCM under a key derived from the device key.
///
/// - The directory and every file are excluded from iCloud/iTunes backup.
/// - iOS: file protection "until first user authentication" (the extension runs on a locked phone).
/// - Atomic writes: a crash leaves the old record or the new one, never half of one.
/// - The device key is device-only, so a file copied elsewhere is unreadable anyway.
public final class FileOlmStore: OlmRecordStore, @unchecked Sendable {
    public let directory: URL
    let keys: OlmDeviceKeyProvider
    /// The notification extension opens the store read-only: it never creates the device key.
    let createKey: Bool

    public init(directory: URL, keys: OlmDeviceKeyProvider, createKey: Bool = true) {
        self.directory = directory
        self.keys = keys
        self.createKey = createKey
    }

    /// Where the app and its notification extension keep the records: `Olm/` in the App Group
    /// container (one path for both, so the extension reads what the app wrote). nil: no App Group.
    public static func appGroupDirectory(_ groupIdentifier: String) -> URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: groupIdentifier)?
            .appendingPathComponent("Olm", isDirectory: true)
    }

    /// Never in a backup: the directory itself is excluded (covers files created later too) and each
    /// file again after its atomic replace.
    static func excludeFromBackup(_ url: URL) throws {
        var u = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try u.setResourceValues(values)
    }

    public func fileURL(pairingId: String) -> URL {
        let name = SHA256.hash(data: Data(pairingId.utf8)).prefix(16).map { String(format: "%02x", $0) }.joined()
        return directory.appendingPathComponent("olm-\(name).bin")
    }

    func recordKey() throws -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: try keys.deviceKey(create: createKey)),
                               salt: Data("PinkyBond-olm-record-v1".utf8), info: Data(), outputByteCount: 32)
    }

    public func pickleKey() throws -> Data {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: try keys.deviceKey(create: createKey)),
                               salt: Data("PinkyBond-olm-pickle-v1".utf8), info: Data(), outputByteCount: 32)
            .withUnsafeBytes { Data($0) }
    }

    public func load(pairingId: String) throws -> OlmRecord? {
        let url = fileURL(pairingId: pairingId)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let sealed = try Data(contentsOf: url)
        // The key first, outside the `try?`: a key that cannot be read NOW (keyUnavailable) is not a
        // corrupt record, and must never make OlmChannel start a new identity over it.
        let key = try recordKey()
        guard let box = try? AES.GCM.SealedBox(combined: sealed),
              let plain = try? AES.GCM.open(box, using: key, authenticating: Data(pairingId.utf8)),
              let record = try? JSONDecoder().decode(OlmRecord.self, from: plain),
              record.pairingId == pairingId else { throw OlmStoreError.corrupt }
        return record
    }

    public func save(_ record: OlmRecord) throws {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        let plain = try enc.encode(record)
        guard let sealed = try AES.GCM.seal(plain, using: try recordKey(), authenticating: Data(record.pairingId.utf8)).combined
        else { throw OlmStoreError.writeFailed }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try Self.excludeFromBackup(directory)
        let url = fileURL(pairingId: record.pairingId)
        #if os(iOS)
        try sealed.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try sealed.write(to: url, options: [.atomic])
        #endif
        try Self.excludeFromBackup(url)
    }

    public func delete(pairingId: String) throws {
        let url = fileURL(pairingId: pairingId)
        if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
    }

    public func deleteAll() throws {
        let files = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        for f in files where f.lastPathComponent.hasPrefix("olm-") { try FileManager.default.removeItem(at: f) }
    }
}

/// In memory, tests and previews. `failWrites` simulates a full disk.
public final class MemoryOlmStore: OlmRecordStore, @unchecked Sendable {
    private let lock = NSLock()
    private var records: [String: Data] = [:]
    let key: Data
    public var failWrites = false
    public private(set) var writes = 0

    public init(pickleKey: Data = Data(repeating: 9, count: 32)) { key = pickleKey }

    public func load(pairingId: String) throws -> OlmRecord? {
        lock.lock(); defer { lock.unlock() }
        return try records[pairingId].map { try JSONDecoder().decode(OlmRecord.self, from: $0) }
    }

    public func pickleKey() throws -> Data { key }

    public func save(_ record: OlmRecord) throws {
        lock.lock(); defer { lock.unlock() }
        if failWrites { throw OlmStoreError.writeFailed }
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        records[record.pairingId] = try enc.encode(record)
        writes += 1
    }

    public func delete(pairingId: String) throws {
        lock.lock(); defer { lock.unlock() }
        records[pairingId] = nil
    }

    public func deleteAll() throws {
        lock.lock(); defer { lock.unlock() }
        records = [:]
    }

    /// The stored bytes, for "nothing was written" assertions.
    public func raw(_ pairingId: String) -> Data? {
        lock.lock(); defer { lock.unlock() }
        return records[pairingId]
    }
}
