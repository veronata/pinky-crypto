// SPDX-License-Identifier: Apache-2.0
//
// From the iOS apps (`OlmChannel.swift`; in the store releases since PinkyBloom 1.45 / PinkyBond 1.32).

import CryptoKit
import Foundation
import PinkyRatchet

// MARK: - The seam to the outer layer

/// One key that may bind an Olm identity to the pair.
public struct OlmBindingKey: Sendable {
    public let tier: OlmTier
    public let key: Data
    public init(tier: OlmTier, key: Data) { self.tier = tier; self.key = key }
}

public enum OlmOuterOpened: Equatable, Sendable {
    case opened(Data)
    /// The outer layer refused the row on purpose (psk_v2: K-only content after the lock).
    case refused
    case failed
}

/// The outer envelope Olm sits inside: today's K (psk v1), or psk_v2's K2 envelope with its AAD.
/// The relay service implements it once per outer scheme; this layer never sees K or K2 except
/// through ``bindingKey()`` and ``acceptedBindingKeys()``.
public protocol OlmOuterSeal: Sendable {
    /// Seal for the relay. nil: not now (psk_v2: a restored phone waiting for its scan).
    func seal(type: String, plaintext: Data) -> String?
    func open(type: String, ciphertext: String) -> OlmOuterOpened
    /// The key this phone binds its own identity with now: K2 when the pair is on the in-person key,
    /// else K. nil: no pairing.
    func bindingKey() -> OlmBindingKey?
    /// Keys a partner's `olm_keys` may verify under. On the in-person key: K2 only, never K.
    func acceptedBindingKeys() -> [OlmBindingKey]
}

// MARK: - Inputs and results

public enum OlmRole: String, Sendable {
    case bloom
    case bond
    public var partner: OlmRole { self == .bloom ? .bond : .bloom }
}

/// A relay row after the outer layer opened it.
public struct OlmRow: Sendable {
    public let id: String
    public let type: String
    public let opened: Data
    /// Server creation time; rows are opened in this order (Olm keeps only 40 skipped keys).
    public let at: Double
    public init(id: String, type: String, opened: Data, at: Double) {
        self.id = id; self.type = type; self.opened = opened; self.at = at
    }
}

public struct OlmSealedRow: Sendable {
    public let id: String
    public let type: String
    public let ciphertext: String
    public let at: Double
    public init(id: String, type: String, ciphertext: String, at: Double) {
        self.id = id; self.type = type; self.ciphertext = ciphertext; self.at = at
    }
}

public enum OlmRefusal: String, Sendable {
    /// Outer-only content after the partner moved to Olm. Never shown.
    case downgrade
    /// The relay type outside does not match the one sealed inside the ratchet.
    case typeMismatch
    /// A pre-key message from an identity that is not the partner's verified one.
    case identityMismatch
    /// An `olm_keys` that is malformed, fails its MAC, is under K on an in-person pair, or is older.
    case badKeys
    case outer
}

public enum OlmFailure: String, Sendable {
    case malformed
    case decrypt
    /// A message for a session this phone does not have (lost state, restore). Repair started.
    case unknownSession
    case noPartnerKeys
    case outer
}

public enum OlmOpenResult: Equatable, Sendable {
    /// The plaintext the relay service handles as before.
    case content(Data)
    /// Consumed by this layer (`olm_keys`, `olm_start`).
    case control
    /// Already opened once. Drop it quietly (the relay re-delivers until acked).
    case duplicate
    case refused(OlmRefusal)
    case failed(OlmFailure)
}

public enum OlmSealResult: Equatable, Sendable {
    case sealed(String)
    /// Keep it queued: no session yet on a pair that must use one (or the outer layer said not now).
    case notNow
    case failed
}

public enum OlmStatus: String, Sendable {
    /// Partner has not shown olm_v1.
    case off
    /// Keys exchanged or advertised; no confirmed session yet.
    case waiting
    /// Session up and the partner has used it: every message has its own key.
    case on
    /// The pair used Olm and the session was lost: content waits while a new one starts.
    case repairing
}

/// An app event the relay service must queue in its durable outbox (outer-only for `olm_keys`;
/// `olm_start` is sealed through ``OlmChannel/seal(type:plaintext:)`` like any app event).
public struct OlmControl: Equatable, Sendable {
    public let kind: String
    public let extra: [String: String]
    public func json(eventID: String = UUID().uuidString, timestamp: Double = Date().timeIntervalSince1970) -> Data {
        OlmWire.appEventJSON(kind: kind, extra: extra, eventID: eventID, timestamp: timestamp)
    }
}

public enum OlmNotice: String, Sendable {
    /// The partner's Olm identity changed (reinstall, new phone), verified under the pairing key.
    /// Shown once in the chat as a calm line (``OlmNotice/partnerChangedText``).
    case partnerChanged

    /// English; translated at the cut.
    public static let partnerChangedText = "Your partner's phone changed. Your chat is still locked to your two phones."
}

// MARK: - The channel

/// olm_v1 for one pairing on one phone (spec/OLM-V1-SPEC.md).
///
/// ONE WRITER: only the app process creates an `OlmChannel`, and every call that changes state holds
/// its lock and persists before it returns. The notification extension uses ``OlmPeek`` and never
/// gets a store it could write to.
public final class OlmChannel: @unchecked Sendable {
    public let pairingId: String
    public let role: OlmRole
    let store: OlmRecordStore
    let outer: OlmOuterSeal
    let outerOnlyKinds: Set<String>
    let now: @Sendable () -> Int64
    let pk: Data

    private let lock = NSLock()
    /// `close()`d: this pairing was forgotten (unpair); nothing may write its record again.
    private var closed = false
    private var rec: OlmRecord
    private var account: RatchetAccount
    private var session: RatchetSession?
    private var prev: RatchetSession?

    /// Outer-only content refused since launch (a count, `olm_downgrade_refused`).
    public private(set) var refusedCount = 0
    /// Announcements refused (bad MAC, K on an in-person pair, older identity).
    public private(set) var refusedKeysCount = 0

    static let seenLimit = 512
    static let retiredLimit = 8
    /// Opened-but-undelivered content kept in the record (``OlmRecord/held``): rows, and total bytes.
    static let heldLimit = 256
    static let heldBytesLimit = 4 * 1024 * 1024
    /// Bond asks again for a session when the one it asked for has not come after this long.
    static let awaitRetryMs: Int64 = 10 * 60 * 1000

    public init(pairingId: String, role: OlmRole, store: OlmRecordStore, outer: OlmOuterSeal,
                outerOnlyKinds: Set<String> = OlmWire.defaultOuterOnlyKinds,
                restored: Bool = false,
                now: @escaping @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }) throws {
        self.pairingId = pairingId
        self.role = role
        self.store = store
        self.outer = outer
        self.outerOnlyKinds = outerOnlyKinds.union([OlmWire.keysKind])
        self.now = now
        pk = try store.pickleKey()

        var existed = false
        var loaded: OlmRecord?
        do {
            loaded = try store.load(pairingId: pairingId)
        } catch OlmStoreError.keyUnavailable {
            // The record may be fine; its key just cannot be read now. Not ready: try again later.
            throw OlmStoreError.keyUnavailable
        } catch {
            existed = true // corrupt: start a new identity (the protocol's reset), keep the pair on Olm
        }
        if let loaded, loaded.role == role.rawValue,
           let acc = try? RatchetAccount.fromPickle(pickle: loaded.account, key: pk) {
            rec = loaded
            account = acc
            session = loaded.session.flatMap { try? RatchetSession.fromPickle(pickle: $0, key: pk) }
            prev = loaded.prev.flatMap { try? RatchetSession.fromPickle(pickle: $0, key: pk) }
            if session == nil { rec.session = nil; rec.sid = nil }
            if prev == nil { rec.prev = nil; rec.prevSid = nil }
            if restored, !rec.olmOnly {
                rec.olmOnly = true
                try persist()
            }
        } else {
            existed = existed || loaded != nil
            let acc = RatchetAccount()
            let fk = try acc.generateFallbackKey()
            try acc.markKeysAsPublished()
            account = acc
            rec = OlmRecord(pairingId: pairingId, role: role.rawValue, account: try acc.pickle(key: pk),
                            gen: now(), fk: fk.base64EncodedString())
            // A restored phone whose backup said the pair used Olm starts sticky: it never seals
            // outer-only content its partner would refuse.
            rec.olmOnly = existed || restored
            try persist()
        }
    }

    /// Delete this pairing's Olm state (unpair, delete all data).
    public static func forget(pairingId: String, store: OlmRecordStore) {
        try? store.delete(pairingId: pairingId)
    }

    /// Delete every pairing's Olm state (unpair: the id may already be gone).
    public static func forgetAll(store: OlmRecordStore) {
        try? store.deleteAll()
    }

    /// The one fact a chat backup may carry about olm_v1 (never a key): this pair has used Olm, so a
    /// phone restored from the backup must never send outer-only content.
    public static func usesOlm(pairingId: String, reader: OlmRecordReader) -> Bool {
        guard let rec = (try? reader.load(pairingId: pairingId)) ?? nil else { return false }
        return rec.olmOnly || rec.lock || rec.sid != nil
    }

    /// A restore said this pair used Olm: write this phone's record sticky (`olmOnly`) before the app
    /// sends anything, so it never seals outer-only content its partner would refuse. No outer layer is
    /// needed: nothing is sealed or announced here. False when the record could not be written.
    @discardableResult
    public static func seedRestored(pairingId: String, role: OlmRole, store: OlmRecordStore) -> Bool {
        (try? OlmChannel(pairingId: pairingId, role: role, store: store, outer: NoOuter(), restored: true)) != nil
    }

    private struct NoOuter: OlmOuterSeal {
        func seal(type: String, plaintext: Data) -> String? { nil }
        func open(type: String, ciphertext: String) -> OlmOuterOpened { .failed }
        func bindingKey() -> OlmBindingKey? { nil }
        func acceptedBindingKeys() -> [OlmBindingKey] { [] }
    }

    /// The relay marked these rows delivered: what they carried is stored, so their held copies go.
    public func delivered(rowIds: [String]) {
        lock.lock(); defer { lock.unlock() }
        guard let held = rec.held, !held.isEmpty else { return }
        let ids = Set(rowIds)
        let kept = held.filter { !ids.contains($0.id) }
        guard kept.count != held.count else { return }
        rec.held = kept.isEmpty ? nil : kept
        try? persist()
    }

    // MARK: Status

    public var status: OlmStatus {
        lock.lock(); defer { lock.unlock() }
        if rec.olmOnly && (session == nil || rec.awaitingSince > 0) { return .repairing }
        if session != nil && rec.lock { return .on }
        if rec.advertised || rec.partner != nil || session != nil { return .waiting }
        return .off
    }

    /// A copy of the stored state (tests, diagnostics). Pickles are encrypted.
    public var record: OlmRecord {
        lock.lock(); defer { lock.unlock() }
        return rec
    }

    public var identityKey: Data {
        (try? account.identityKeys().curve25519) ?? Data()
    }

    // MARK: Capability

    /// The partner's capability list as the server last reported it.
    public func partnerCapabilities(_ caps: Set<String>) {
        lock.lock(); defer { lock.unlock() }
        let adv = caps.contains(OlmWire.capability)
        // Only ever learnt, never unlearnt: a server that drops the token can delay the start of
        // Olm, never undo it (the session state is sticky on its own anyway).
        guard adv, !rec.advertised else { return }
        rec.advertised = true
        try? persist()
    }

    // MARK: Control

    /// App events this phone owes the partner. The caller queues them in its durable outbox right
    /// away; they count as sent from here on.
    public func takeControl() -> [OlmControl] {
        lock.lock(); defer { lock.unlock() }
        guard let bk = outer.bindingKey() else { return [] }
        var out: [OlmControl] = []
        let before = rec
        let t = now()
        if role == .bond, rec.awaitingSince > 0, t - rec.awaitingSince > Self.awaitRetryMs {
            rec.oweReset = true
        }
        if role == .bond, rec.olmOnly, session == nil, rec.awaitingSince == 0 {
            rec.oweReset = true
        }
        if rec.advertised || rec.partner != nil {
            if rec.oweReset, let fk = try? account.generateFallbackKey() {
                // A new session request carries a fresh fallback key: the old one may have been used.
                try? account.markKeysAsPublished()
                rec.fk = fk.base64EncodedString()
            }
            let stale = rec.sent.map { $0.gen != rec.gen || $0.tier != bk.tier || $0.fk != rec.fk } ?? true
            // Never answered: the announcement may have been lost (refused by the server), so send it again.
            let unanswered = rec.partner == nil && rec.sent.map { t - ($0.at ?? 0) > Self.awaitRetryMs } ?? false
            if stale || unanswered || rec.oweReply || rec.oweReset, let ids = try? account.identityKeys(),
               let fk = OlmWire.canonicalBase64(rec.fk) {
                let keys = OlmKeys.signed(gen: rec.gen, ik: ids.curve25519, sk: ids.ed25519, fk: fk, tier: bk.tier,
                                          reply: rec.partner != nil, reset: rec.oweReset,
                                          pairingId: pairingId, senderRole: role.rawValue, pairingKey: bk.key)
                out.append(OlmControl(kind: OlmWire.keysKind, extra: keys.extra))
                rec.sent = .init(gen: rec.gen, tier: bk.tier, fk: rec.fk, at: t)
                rec.oweReply = false
                if rec.oweReset {
                    rec.oweReset = false
                    rec.awaitingSince = t
                }
            }
        }
        if rec.needStart, let sid = rec.sid, session != nil {
            out.append(OlmControl(kind: OlmWire.startKind, extra: ["v": "1", "sid": sid]))
            rec.needStart = false
        }
        if rec != before, (try? persist()) == nil {
            rec = before
            return []
        }
        return out
    }

    /// Notices for the chat, once each.
    public func takeNotices() -> [OlmNotice] {
        lock.lock(); defer { lock.unlock() }
        guard !rec.notices.isEmpty else { return [] }
        let n = rec.notices.compactMap(OlmNotice.init(rawValue:))
        rec.notices = []
        try? persist()
        return n
    }

    // MARK: Seal

    /// Seal `plaintext` for relay type `type`: through Olm when the pair has a session, outer-only
    /// before the pair ever used Olm, and NEVER outer-only after (``OlmSealResult/notNow`` instead).
    /// The new session state is persisted before the ciphertext is returned.
    public func seal(type: String, plaintext: Data) -> OlmSealResult {
        guard OlmWire.olmTypes.contains(type) else { return outerOnly(type, plaintext) }
        if type == "app_event" || type == "app_event_ephemeral", let ev = OlmWire.appEventKind(plaintext) {
            if outerOnlyKinds.contains(ev.kind) { return outerOnly(type, plaintext) }
        }

        lock.lock()
        if session == nil, role == .bloom, rec.partner != nil {
            if (try? createOutbound()) == nil {
                lock.unlock()
                return .failed
            }
        }
        guard let s = session, let sid = rec.sid else {
            let mustWait = rec.olmOnly || rec.partner != nil
            if mustWait, role == .bond, rec.awaitingSince == 0 { rec.oweReset = true }
            if mustWait { try? persist() }
            lock.unlock()
            if let ev = OlmWire.appEventKind(plaintext), ev.kind == OlmWire.startKind { return .failed }
            return mustWait ? .notNow : outerOnly(type, plaintext)
        }
        let before = rec
        guard let snapshot = try? s.pickle(key: pk),
              let ct = try? s.encrypt(plaintext: OlmWire.inner(type: type, payload: plaintext)) else {
            lock.unlock()
            return .failed
        }
        rec.olmOnly = true
        rec.needStart = false
        do {
            try persist()
        } catch {
            // Never send what was not persisted: put the ratchet back as it was.
            session = try? RatchetSession.fromPickle(pickle: snapshot, key: pk)
            rec = before
            lock.unlock()
            return .failed
        }
        lock.unlock()
        let frame = OlmWire.encodeFrame(.init(messageType: ct.messageType, sessionId: sid, body: ct.body))
        guard let sealed = outer.seal(type: type, plaintext: frame) else { return .notNow }
        return .sealed(sealed)
    }

    private func outerOnly(_ type: String, _ plaintext: Data) -> OlmSealResult {
        outer.seal(type: type, plaintext: plaintext).map(OlmSealResult.sealed) ?? .notNow
    }

    // MARK: Open

    /// Open rows the relay delivered, outer layer first. Results in input order.
    public func open(sealed rows: [OlmSealedRow]) -> [OlmOpenResult] {
        var results = [OlmOpenResult?](repeating: nil, count: rows.count)
        var inner: [OlmRow] = []
        var index: [Int] = []
        for (i, r) in rows.enumerated() {
            switch outer.open(type: r.type, ciphertext: r.ciphertext) {
            case .opened(let d):
                inner.append(OlmRow(id: r.id, type: r.type, opened: d, at: r.at))
                index.append(i)
            case .refused: results[i] = .refused(.outer)
            case .failed: results[i] = .failed(.outer)
            }
        }
        for (j, res) in open(rows: inner).enumerated() { results[index[j]] = res }
        return results.map { $0 ?? .failed(.outer) }
    }

    /// Open rows whose outer layer is already open (psk_v2's batch opens them). Rows are handled in
    /// `at` order; every row is judged against the lock as it was when the batch began, and the
    /// state is persisted once at the end.
    public func open(rows: [OlmRow]) -> [OlmOpenResult] {
        lock.lock(); defer { lock.unlock() }
        let lockAtStart = rec.lock
        var openedOlm = false
        var results = [OlmOpenResult](repeating: .failed(.malformed), count: rows.count)
        let order = rows.indices.sorted { (rows[$0].at, $0) < (rows[$1].at, $1) }
        for i in order {
            results[i] = openOne(rows[i], lockAtStart: lockAtStart, openedOlm: &openedOlm)
        }
        if openedOlm { rec.lock = true }
        // A failed save loses no message: the old state still opens these rows when they come again.
        try? persist()
        return results
    }

    private func openOne(_ row: OlmRow, lockAtStart: Bool, openedOlm: inout Bool) -> OlmOpenResult {
        guard OlmWire.olmTypes.contains(row.type) else { return .content(row.opened) }
        guard OlmWire.isFrame(row.opened) else {
            if row.type == "app_event", let ev = OlmWire.appEventKind(row.opened) {
                if ev.kind == OlmWire.keysKind { return handleKeys(ev.extra) }
                if outerOnlyKinds.contains(ev.kind) { return .content(row.opened) }
            }
            if lockAtStart {
                refusedCount += 1
                return .refused(.downgrade)
            }
            return .content(row.opened)
        }
        guard let f = OlmWire.decodeFrame(row.opened) else { return .failed(.malformed) }
        if !row.id.isEmpty, let kept = rec.held?.first(where: { $0.id == row.id && $0.type == row.type }),
           let payload = Data(base64Encoded: kept.d) {
            return .content(payload)
        }
        let h = Self.shortHash(f.body)
        if rec.seen.contains(h) { return .duplicate }
        let msg = OlmCiphertext(messageType: f.messageType, body: f.body)

        var plain: Data?
        if f.sessionId == rec.sid, let s = session {
            plain = try? s.decrypt(message: msg)
        } else if f.sessionId == rec.prevSid, let p = prev {
            plain = try? p.decrypt(message: msg)
        } else if f.messageType == 0 {
            guard let partner = rec.partner, let pik = OlmWire.canonicalBase64(partner.ik) else {
                return .failed(.noPartnerKeys)
            }
            guard let info = try? preKeyInfo(message: msg), info.sessionId == f.sessionId else {
                return .failed(.malformed)
            }
            guard info.identityKey == pik else { return .refused(.identityMismatch) }
            guard let inbound = try? account.createInboundSession(partnerIdentityKey: pik, message: msg) else {
                return .failed(.decrypt)
            }
            install(inbound.session, sid: f.sessionId)
            rec.awaitingSince = 0
            rec.oweReset = false
            plain = inbound.plaintext
        } else {
            if !rec.retired.contains(f.sessionId) { startRepair() }
            return .failed(.unknownSession)
        }
        guard let plain else { return .failed(.decrypt) }
        remember(h)
        openedOlm = true
        guard let (t, payload) = OlmWire.splitInner(plain), t == row.type else { return .refused(.typeMismatch) }
        if t == "app_event", let ev = OlmWire.appEventKind(payload), ev.kind == OlmWire.startKind {
            return .control
        }
        if !row.id.isEmpty { hold(id: row.id, type: t, payload: payload) }
        return .content(payload)
    }

    private func hold(id: String, type: String, payload: Data) {
        var held = rec.held ?? []
        held.removeAll { $0.id == id }
        held.append(.init(id: id, type: type, d: payload.base64EncodedString()))
        var bytes = held.reduce(0) { $0 + $1.d.utf8.count }
        while held.count > Self.heldLimit || (bytes > Self.heldBytesLimit && held.count > 1) {
            bytes -= held.removeFirst().d.utf8.count
        }
        rec.held = held
    }

    private func handleKeys(_ extra: [String: String]) -> OlmOpenResult {
        guard let keys = OlmKeys(extra: extra) else {
            refusedKeysCount += 1
            return .refused(.badKeys)
        }
        let verified = outer.acceptedBindingKeys().contains {
            $0.tier == keys.tier && keys.verifies(pairingId: pairingId, senderRole: role.partner.rawValue, pairingKey: $0.key)
        }
        guard verified else {
            refusedKeysCount += 1
            return .refused(.badKeys)
        }
        let ik = keys.ik.base64EncodedString()
        if let p = rec.partner {
            // An older identity, or a second identity at the same generation: a replay, refused.
            if keys.gen < p.gen || (keys.gen == p.gen && p.ik != ik) {
                refusedKeysCount += 1
                return .refused(.badKeys)
            }
        }
        let changed = rec.partner.map { $0.ik != ik } ?? false
        let isNew = rec.partner == nil || changed
        if changed {
            rec.notices.append(OlmNotice.partnerChanged.rawValue)
            // The current session is with the old identity: keep it only for late messages.
            if let s = session, let sid = rec.sid {
                prev = s
                rec.prevSid = sid
                retire(sid)
            }
            session = nil
            rec.sid = nil
        }
        rec.partner = .init(ik: ik, sk: keys.sk.base64EncodedString(), fk: keys.fk.base64EncodedString(),
                            gen: keys.gen, tier: keys.tier)
        rec.advertised = true
        if !keys.reply { rec.oweReply = true }
        switch role {
        case .bloom:
            if isNew || keys.reset || session == nil { try? createOutbound() }
        case .bond:
            if isNew && session == nil { rec.awaitingSince = now() }
        }
        return .control
    }

    // MARK: Session bookkeeping

    private func createOutbound() throws {
        guard let p = rec.partner, let ik = OlmWire.canonicalBase64(p.ik), let fk = OlmWire.canonicalBase64(p.fk) else {
            return
        }
        let s = try account.createOutboundSession(partnerIdentityKey: ik, partnerFallbackKey: fk)
        install(s, sid: try s.sessionId())
        rec.needStart = true
        rec.awaitingSince = 0
        rec.oweReset = false
    }

    private func install(_ s: RatchetSession, sid: String) {
        if let old = session, let oldSid = rec.sid, oldSid != sid {
            prev = old
            rec.prevSid = oldSid
            retire(oldSid)
        }
        session = s
        rec.sid = sid
        rec.olmOnly = true
    }

    /// A message arrived for a session this phone does not have. Bloom starts a new one if it has
    /// none; Bond asks Bloom for one (once, until it arrives). Never falls back to outer-only.
    private func startRepair() {
        switch role {
        case .bloom:
            if session == nil, rec.partner != nil { try? createOutbound() }
        case .bond:
            if rec.awaitingSince == 0 { rec.oweReset = true }
        }
    }

    private func retire(_ sid: String) {
        rec.retired.removeAll { $0 == sid }
        rec.retired.append(sid)
        if rec.retired.count > Self.retiredLimit { rec.retired.removeFirst(rec.retired.count - Self.retiredLimit) }
    }

    private func remember(_ h: String) {
        rec.seen.append(h)
        if rec.seen.count > Self.seenLimit { rec.seen.removeFirst(rec.seen.count - Self.seenLimit) }
    }

    static func shortHash(_ d: Data) -> String {
        SHA256.hash(data: d).prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    /// Unpair: after this returns, this instance never writes its record again (a seal, an open or a
    /// status read still in flight would otherwise put a deleted pairing's keys back on disk).
    public func close() {
        lock.lock(); closed = true; lock.unlock()
    }

    private func persist() throws {
        if closed { return }
        rec.account = try account.pickle(key: pk)
        rec.session = try session?.pickle(key: pk)
        rec.prev = try prev?.pickle(key: pk)
        if session == nil { rec.sid = nil }
        if prev == nil { rec.prevSid = nil }
        try store.save(rec)
    }
}

// MARK: - The notification extension's read-only path

/// What the notification extension may do with olm_v1: open a row from a READ-ONLY copy of the
/// record and never write anything. The app opens the same row again later from the stored state, so
/// nothing the extension does can move the ratchet, lose a key, or race the app.
public enum OlmPeek {
    public enum Result: Equatable, Sendable {
        case content(Data)
        /// Show the generic notification; the app opens it when it next runs.
        case generic
    }

    /// `rowId`: the relay row's id, so content the app already opened (and holds until the row is
    /// marked delivered) still shows instead of the generic text.
    public static func open(reader: OlmRecordReader, pairingId: String, type: String, opened: Data,
                            rowId: String? = nil) -> Result {
        guard OlmWire.olmTypes.contains(type) else { return .content(opened) }
        let rec: OlmRecord?
        do { rec = try reader.load(pairingId: pairingId) } catch { return .generic }
        guard OlmWire.isFrame(opened) else {
            // Outer-only content after the partner moved to Olm would be refused by the app.
            return (rec?.lock ?? false) ? .generic : .content(opened)
        }
        if let rowId, !rowId.isEmpty, let kept = rec?.held?.first(where: { $0.id == rowId && $0.type == type }),
           let payload = Data(base64Encoded: kept.d) {
            return .content(payload)
        }
        guard let rec, let f = OlmWire.decodeFrame(opened), let pk = try? reader.pickleKey() else { return .generic }
        let pickle: String?
        if f.sessionId == rec.sid { pickle = rec.session }
        else if f.sessionId == rec.prevSid { pickle = rec.prev }
        else { pickle = nil } // a new session would change the account: the app's job
        // A fresh object from the stored pickle IS the copy; it is dropped when this returns.
        guard let pickle, let copy = try? RatchetSession.fromPickle(pickle: pickle, key: pk),
              let plain = try? copy.decrypt(message: OlmCiphertext(messageType: f.messageType, body: f.body)),
              let (t, payload) = OlmWire.splitInner(plain), t == type else { return .generic }
        return .content(payload)
    }
}
