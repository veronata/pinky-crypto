// SPDX-License-Identifier: Apache-2.0
//
// From the iOS apps (`PskV2.swift`; in store releases since 2026-12-21). Edits: the in-app statement switch
// (`PairingClaims`) and a UI notification name are left out; comments name paths in this repository.

import Foundation
import CryptoKit

// MARK: - psk_v2: the in-person key for messages (spec/PSK-V2-SPEC.md)
//
// Mirrors the TypeScript reference `ts/src/pskV2.ts` function for function, and is checked against the
// shared vectors `vectors/psk-v2-vectors.json` (PskV2VectorTests), which the Kotlin and TypeScript
// suites assert too. K2 replaces K ONLY as the AES-GCM key of relay messages (and legacy v1
// media blobs); relay auth, the 6-digit code, the check QR and the call key keep deriving from K.
// Nothing here logs a key or a secret.

public enum PskV2 {
    public static let pskSalt = "PinkyBond-v2-psk"
    public static let confirmSalt = "PinkyBond-v2-confirm"
    public static let confirmLabel = "PinkyBond-v2-confirm"
    public static let aadLabel = "PinkyBond-v2"
    public static let wirePrefix = "v2."
    /// Advertised in `push:registerDeviceToken` capabilities.
    public static let capability = "psk_v2"
    /// The app-event kind that carries a confirmation MAC.
    public static let confirmKind = "psk_confirm"
    public static let padMin = 256
    public static let padStep = 16_384
    public static let nonceBytes = 12
    public static let tagBytes = 16
    /// A secret this phone SHOWED is good this long unless the partner confirms it.
    public static let shownTTLMillis: Int64 = 10 * 60 * 1000

    // MARK: 1. Keys

    /// K2 = HKDF-SHA256(K ‖ s, salt "PinkyBond-v2-psk", info "", 32).
    public static func messageKey(sessionKey: Data, secret: Data) -> Data? {
        guard sessionKey.count == 32, secret.count == KeyInLink.inPersonSecretBytes else { return nil }
        return hkdf(sessionKey + secret, salt: pskSalt)
    }

    /// CK = HKDF-SHA256(K2, salt "PinkyBond-v2-confirm", info "", 32).
    public static func confirmKey(messageKey k2: Data) -> Data { hkdf(k2, salt: confirmSalt) }

    static func hkdf(_ ikm: Data, salt: String) -> Data {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: Data(salt.utf8), info: Data(),
                               outputByteCount: 32).withUnsafeBytes { Data($0) }
    }

    // MARK: 2. Envelope

    static func lp(_ s: String) -> Data {
        let b = Data(s.utf8)
        var n = UInt32(b.count).bigEndian
        return Data(bytes: &n, count: 4) + b
    }

    public static func aad(messageType: String, senderRole: String, pairingID: String) -> Data {
        lp(aadLabel) + lp(messageType) + lp(senderRole) + lp(pairingID)
    }

    public static func bucket(_ n: Int) -> Int {
        if n <= padStep {
            var b = padMin
            while b < n { b *= 2 }
            return b
        }
        return (n + padStep - 1) / padStep * padStep
    }

    public static func pad(_ plain: Data) -> Data {
        var out = Data(plain)
        out.append(0x80)
        out.append(Data(count: bucket(plain.count + 1) - out.count))
        return out
    }

    public static func unpad(_ padded: Data) -> Data? {
        let b = [UInt8](padded)
        var i = b.count - 1
        while i >= 0 && b[i] == 0 { i -= 1 }
        guard i >= 0, b[i] == 0x80 else { return nil }
        return Data(b[0..<i])
    }

    public static func isV2(_ wire: String) -> Bool { wire.hasPrefix(wirePrefix) }

    /// "v2." ‖ base64(nonce ‖ AES-256-GCM(K2, nonce, pad(plain), aad) ‖ tag). `nonce` only for vectors.
    public static func seal(_ plain: Data, messageKey k2: Data, messageType: String, senderRole: String,
                            pairingID: String, nonce: Data? = nil) -> String? {
        sealPadded(pad(plain), messageKey: k2, messageType: messageType, senderRole: senderRole, pairingID: pairingID, nonce: nonce)
    }

    static func sealPadded(_ padded: Data, messageKey k2: Data, messageType: String, senderRole: String,
                           pairingID: String, nonce: Data?) -> String? {
        do {
            let n = try nonce.map { try AES.GCM.Nonce(data: $0) } ?? AES.GCM.Nonce()
            let box = try AES.GCM.seal(padded, using: SymmetricKey(data: k2), nonce: n,
                                       authenticating: aad(messageType: messageType, senderRole: senderRole, pairingID: pairingID))
            guard let combined = box.combined else { return nil }
            return wirePrefix + combined.base64EncodedString()
        } catch {
            return nil
        }
    }

    /// The plaintext, or nil on ANY failure. `senderRole` is the role the receiver expects: its partner's.
    public static func open(_ wire: String, messageKey k2: Data, messageType: String, senderRole: String, pairingID: String) -> Data? {
        guard isV2(wire) else { return nil }
        let body = String(wire.dropFirst(wirePrefix.count))
        guard let raw = Data(base64Encoded: body), raw.base64EncodedString() == body,
              raw.count >= nonceBytes + padMin + tagBytes,
              let box = try? AES.GCM.SealedBox(combined: raw),
              let padded = try? AES.GCM.open(box, using: SymmetricKey(data: k2),
                                             authenticating: aad(messageType: messageType, senderRole: senderRole, pairingID: pairingID))
        else { return nil }
        return unpad(padded)
    }

    // MARK: 3. Confirmation

    public static func confirmMessage(pairingID: String, senderRole: String) -> Data {
        lp(confirmLabel) + lp(pairingID) + lp(senderRole)
    }

    /// base64(HMAC-SHA256(CK, lp(label) ‖ lp(pairingId) ‖ lp(senderRole))).
    public static func confirmMAC(sessionKey: Data, secret: Data, pairingID: String, senderRole: String) -> String? {
        guard let k2 = messageKey(sessionKey: sessionKey, secret: secret) else { return nil }
        let mac = HMAC<SHA256>.authenticationCode(for: confirmMessage(pairingID: pairingID, senderRole: senderRole),
                                                   using: SymmetricKey(data: confirmKey(messageKey: k2)))
        return Data(mac).base64EncodedString()
    }

    public static func verifyConfirmMAC(_ mac: String, sessionKey: Data, secret: Data, pairingID: String, senderRole: String) -> Bool {
        guard let want = confirmMAC(sessionKey: sessionKey, secret: secret, pairingID: pairingID, senderRole: senderRole) else { return false }
        return KeyInLink.constantTimeEqual(Data(mac.utf8), Data(want.utf8))
    }

    // MARK: 4. Check QR with s

    public static func checkPayload(sessionKey: Data, secret: Data) -> String? {
        guard let check = KeyInLink.checkPayload(sessionKey: sessionKey), secret.count == KeyInLink.inPersonSecretBytes else { return nil }
        return check + "&s=" + KeyInLink.base64URL(secret)
    }

    public enum CheckScan: Equatable, Sendable {
        /// The check matched; `secret` is the QR's in-person secret when it carried a well-formed one.
        case match(secret: Data?)
        case mismatch
        case notACheckCode
    }

    /// Scanner side. `s` is returned only with a matching check; a malformed `s` is dropped, never fatal.
    public static func parseCheckScan(_ scanned: String, sessionKey: Data) -> CheckScan {
        let text = scanned.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.hasPrefix(KeyInLink.checkPrefix) else { return .notACheckCode }
        let amp = text.firstIndex(of: "&")
        let checkPart = amp.map { String(text[..<$0]) } ?? text
        guard KeyInLink.isCheckPayload(checkPart) else { return .notACheckCode }
        switch KeyInLink.compareCheck(scanned: checkPart, sessionKey: sessionKey) {
        case .match: break
        case .mismatch: return .mismatch
        case .notACheckCode: return .notACheckCode
        }
        var secret: Data?
        var count = 0
        if let amp {
            for param in text[text.index(after: amp)...].split(separator: "&", omittingEmptySubsequences: false) where param.hasPrefix("s=") {
                count += 1
                secret = KeyInLink.fromBase64URLExact(String(param.dropFirst(2)), length: KeyInLink.inPersonSecretBytes)
            }
        }
        return .match(secret: count == 1 ? secret : nil)
    }
}

// MARK: - 5. The record and its state machine

/// One per pairing, persisted beside K in device-only storage (the iOS apps use the Keychain), never in a backup.
/// `send` and `lock` only ever go false → true. Value type: every transition returns a new record.
public struct PskV2Record: Codable, Equatable, Sendable {
    public enum Origin: String, Codable, Sendable { case pairing, shown, scanned }

    public struct Secret: Codable, Equatable, Sendable {
        public var s: Data
        public var origin: Origin
        /// Epoch millis it was stored / minted.
        public var at: Int64
        /// This phone's confirmation for it was handed to the relay.
        public var hello: Bool
        /// The partner proved it holds it (its MAC verified, or its v2 row opened under it).
        public var ok: Bool
    }

    public enum Slot: String, Sendable { case active, candidate, previous }

    public var v = 1
    public var pairingID: String
    public var active: Secret?
    public var candidate: Secret?
    /// The active secret before the last rotation: still OPENS the partner's rows, never seals.
    public var previous: Data?
    /// This phone seals partner content under K2(active) only, never K again.
    public var send = false
    /// This phone refuses K-only content from the partner.
    public var lock = false
    /// A v2 row arrived that no secret here opens: scan again.
    public var rescan = false
    /// This phone refused K-only content from the partner: the partner needs a new scan.
    public var partnerStale = false
    /// The partner's last confirmation matched none of this phone's secrets.
    public var mismatch = false

    enum CodingKeys: String, CodingKey { case v, pairingID = "pid", active, candidate, previous, send, lock, rescan, partnerStale, mismatch }

    public init(pairingID: String) { self.pairingID = pairingID }

    /// A restored phone whose backup said the pair was on the in-person key (the flag, never the key).
    public static func restored(pairingID: String) -> PskV2Record {
        var r = PskV2Record(pairingID: pairingID)
        r.send = true; r.lock = true; r.rescan = true
        return r
    }

    private static func shownExpired(_ x: Secret?, now: Int64) -> Bool {
        guard let x else { return false }
        return x.origin == .shown && !x.hello && now - x.at > PskV2.shownTTLMillis
    }

    public func storing(_ s: Data, origin: Origin, now: Int64) -> PskV2Record {
        if active?.s == s || candidate?.s == s { return self }
        var r = self
        let fresh = Secret(s: s, origin: origin, at: now, hello: false, ok: false)
        if !send || active == nil {
            r.active = fresh
            r.candidate = nil
        } else {
            r.candidate = fresh
        }
        return r
    }

    /// The secret this phone's check QR carries now: reuse the slot's, or store `minted` when none is usable. A pairing
    /// secret the partner has not proven is never reused: it rode the pairing QR, which a camera app may have opened in
    /// a browser (§7.1, the partner's phone then dropped it), so the check QR carries one only ever on this screen.
    public func qrSecret(now: Int64, minted: Data) -> (record: PskV2Record, secret: Data) {
        let useCandidate = send && active != nil
        let current = useCandidate ? candidate : active
        if let current, !Self.shownExpired(current, now: now), current.origin != .pairing || current.ok {
            return (self, current.s)
        }
        var cleared = self
        if useCandidate { cleared.candidate = nil } else { cleared.active = nil }
        return (cleared.storing(minted, origin: .shown, now: now), minted)
    }

    /// A screenshot, or the screen was captured, while the QR was up: forget the QR slot's secret.
    public func forgettingShown() -> PskV2Record {
        var r = self
        if send && active != nil { r.candidate = nil } else { r.active = nil }
        return r
    }

    public enum SealChoice: Equatable, Sendable {
        case v1
        case v2(Data)
        case refuse
    }

    /// Partner content: K before `send`; K2(active) once sending, only if the partner proved it; never K again.
    public var sealContent: SealChoice {
        guard send else { return .v1 }
        if let active, active.ok { return .v2(active.s) }
        return .refuse
    }

    /// A psk_confirm for `s`: K2(s) once sending (never K), else K (it carries only a MAC).
    public func sealConfirm(_ s: Data) -> SealChoice { send ? .v2(s) : .v1 }

    public var openOrder: [(slot: Slot, secret: Data)] {
        var out: [(Slot, Data)] = []
        if let active { out.append((.active, active.s)) }
        if let candidate { out.append((.candidate, candidate.s)) }
        if let previous { out.append((.previous, previous)) }
        return out
    }

    public enum Received: Equatable, Sendable {
        /// `opened`: the slot that opened it, or nil when none did.
        case v2(opened: Slot?)
        /// `refused`: it opened under K but this phone is locked and it was not a psk_confirm.
        case v1(refused: Bool)
    }

    public func acceptsV1(isConfirm: Bool) -> Bool { !lock || isConfirm }

    private func promoted() -> PskV2Record {
        guard let candidate else { return self }
        var r = self
        r.previous = active?.s ?? previous
        r.active = candidate
        r.candidate = nil
        return r
    }

    private func proven() -> PskV2Record {
        var r = self
        r.active?.ok = true
        return r
    }

    /// Applied for every row after the whole batch was classified.
    public func after(_ row: Received) -> PskV2Record {
        var r = self
        switch row {
        case .v1(let refused):
            if refused { r.partnerStale = true }
        case .v2(nil):
            r.rescan = true
        case .v2(.previous):
            r.lock = true
        case .v2(.candidate), .v2(.active):
            r = (row == .v2(opened: .candidate) ? promoted() : self).proven()
            r.send = true; r.lock = true; r.rescan = false; r.partnerStale = false
        }
        return r
    }

    /// The partner's psk_confirm. `verify(s)` checks its MAC with the PARTNER's role. Returns the updated
    /// record and the secret this phone now owes its own confirmation for, if any.
    public func onConfirm(now: Int64, verify: (Data) -> Bool) -> (record: PskV2Record, reply: Data?) {
        for slot in [Slot.active, .candidate] {
            guard let x = slot == .active ? active : candidate, !Self.shownExpired(x, now: now), verify(x.s) else { continue }
            var next = (slot == .candidate ? promoted() : self).proven()
            next.send = true; next.rescan = false; next.mismatch = false
            let reply = next.active.flatMap { $0.hello ? nil : $0.s }
            return (next, reply)
        }
        var r = self
        r.mismatch = true
        return (r, nil)
    }

    /// Secrets this phone should confirm now, unasked.
    public func confirmsDue(partnerAdvertises: Bool) -> [Data] {
        var out: [Data] = []
        for (x, isActive) in [(active, true), (candidate, false)] {
            guard let x, !x.hello else { continue }
            if x.origin == .scanned || (x.origin == .pairing && partnerAdvertises) || (isActive && send) { out.append(x.s) }
        }
        return out
    }

    public func markingConfirmSent(_ s: Data) -> PskV2Record {
        var r = self
        if r.active?.s == s { r.active?.hello = true }
        if r.candidate?.s == s { r.candidate?.hello = true }
        return r
    }

    public enum Status: String, Sendable { case off, waiting, on, scanAgain }

    public var status: Status {
        if rescan || partnerStale || (send && active?.ok != true) { return .scanAgain }
        if lock && active != nil { return .on }
        if active != nil || send { return .waiting }
        return .off
    }
}

extension PskV2Record.Status {
    /// Status for a phone with no record at all.
    public static func of(_ record: PskV2Record?) -> PskV2Record.Status { record?.status ?? .off }
}

// MARK: - 6. One received row, end to end

public enum PskV2Row {
    public enum Outcome: Equatable, Sendable {
        case accept(Data, PskV2Record.Received)
        case refuse(PskV2Record.Received)
        case drop(PskV2Record.Received?)
    }

    /// Classify one relay row against the record AS IT WAS WHEN THE BATCH BEGAN. `openV1` is the existing
    /// K-only open; `isConfirm` says whether a K-only plaintext is a psk_confirm app event.
    public static func open(_ wire: String, record: PskV2Record, sessionKey: Data, messageType: String, partnerRole: String,
                            openV1: (String) -> Data?, isConfirm: (String, Data) -> Bool) -> Outcome {
        if PskV2.isV2(wire) {
            for (slot, s) in record.openOrder {
                guard let k2 = PskV2.messageKey(sessionKey: sessionKey, secret: s) else { continue }
                if let plain = PskV2.open(wire, messageKey: k2, messageType: messageType, senderRole: partnerRole, pairingID: record.pairingID) {
                    return .accept(plain, .v2(opened: slot))
                }
            }
            return .drop(.v2(opened: nil))
        }
        guard let plain = openV1(wire) else { return .drop(nil) }
        if record.acceptsV1(isConfirm: isConfirm(messageType, plain)) { return .accept(plain, .v1(refused: false)) }
        return .refuse(.v1(refused: true))
    }

    /// Is this K-only plaintext a psk_confirm app event? (Only app events can be.)
    public static func isConfirmEvent(messageType: String, plaintext: Data) -> Bool {
        guard messageType == "app_event",
              let obj = try? JSONSerialization.jsonObject(with: plaintext) as? [String: Any] else { return false }
        return obj["kind"] as? String == PskV2.confirmKind
    }
}

// MARK: - 7. Legacy v1 media blobs (spec §3)

extension PskV2Record {
    /// The key a legacy v1 blob (server storage) is sealed with: K before the switch, K2(active) after,
    /// nil when nothing may be sealed now. `record` nil = no in-person key.
    public static func blobSealKey(sessionKey: Data, record: PskV2Record?) -> Data? {
        switch record?.sealContent ?? .v1 {
        case .v1: return sessionKey
        case .v2(let s): return PskV2.messageKey(sessionKey: sessionKey, secret: s)
        case .refuse: return nil
        }
    }

    /// Keys that may open a legacy v1 blob, in order: the in-person keys, then K unless locked.
    public static func blobOpenKeys(sessionKey: Data, record: PskV2Record?) -> [Data] {
        var keys = (record?.openOrder ?? []).compactMap { PskV2.messageKey(sessionKey: sessionKey, secret: $0.secret) }
        if record?.lock != true { keys.append(sessionKey) }
        return keys
    }
}
