// SPDX-License-Identifier: Apache-2.0
//
// From the iOS apps (`OlmWire.swift`; in store releases since 2026-12-21).

import CryptoKit
import Foundation

/// Byte-level formats of olm_v1 (spec/OLM-V1-SPEC.md). Everything here must match
/// kotlin `OlmWire.kt` byte for byte; vectors/olm-v1-vectors.json pins it.
public enum OlmWire {

    /// Capability token both phones advertise (push:registerDeviceToken).
    public static let capability = "olm_v1"

    /// Relay types whose content goes through Olm (design §5). Everything else (call_signal, ack,
    /// read_receipt, chat_delete) stays outer-only: no content.
    public static let olmTypes: Set<String> = ["chat", "media_chat", "app_event", "app_event_ephemeral", "snapshot"]

    /// App-event kinds of the layer itself.
    public static let keysKind = "olm_keys"
    public static let startKind = "olm_start"

    /// App-event kinds that may travel outer-only even after the pair moved to Olm: the layer's own
    /// key announcement (needed to repair a broken session) and psk_v2's confirmation (needed by a
    /// restored phone; it carries a MAC, never content), and call frame encryption's `call_frames`
    /// statement (no content; it must open under K2 itself, so the receiver knows which in-person
    /// secret it was sealed under before it pins the pair, FORWARD-SECRECY-DESIGN §11.1).
    public static let defaultOuterOnlyKinds: Set<String> = [keysKind, "psk_confirm", "call_frames"]

    /// Prefix of an Olm frame inside the outer plaintext: NUL "olm1." — no outer plaintext an older
    /// build ever sealed starts with NUL (JSON, or bare chat text).
    static let magic: [UInt8] = [0x00, 0x6F, 0x6C, 0x6D, 0x31, 0x2E]

    static let keysLabel = "PinkyBond-olm-keys-v1"

    // MARK: - lp

    /// u32 big-endian byte length of the UTF-8 string, then the bytes (same as psk_v2's lp).
    public static func lp(_ s: String) -> Data { lp(Data(s.utf8)) }

    public static func lp(_ d: Data) -> Data {
        var out = Data()
        let n = UInt32(d.count)
        out.append(contentsOf: [UInt8(n >> 24 & 0xFF), UInt8(n >> 16 & 0xFF), UInt8(n >> 8 & 0xFF), UInt8(n & 0xFF)])
        out.append(d)
        return out
    }

    // MARK: - Identity binding

    /// HMAC key that binds an Olm identity to the pair.
    /// tier k:  HKDF-SHA256(ikm = K,  salt "PinkyBond-v1-olm-identity", info "", 32)
    /// tier k2: HKDF-SHA256(ikm = K2, salt "PinkyBond-v2-olm-identity", info "", 32) (PSK-V2-SPEC §8)
    public static func bindingKey(tier: OlmTier, pairingKey: Data) -> Data {
        let salt = tier == .k2 ? "PinkyBond-v2-olm-identity" : "PinkyBond-v1-olm-identity"
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: pairingKey),
                                         salt: Data(salt.utf8), info: Data(), outputByteCount: 32)
        return key.withUnsafeBytes { Data($0) }
    }

    static func hmac(_ key: Data, _ message: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }

    static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) { diff |= x ^ y }
        return diff == 0
    }

    // MARK: - Base64

    /// Standard padded base64, and only that (re-encoding must give the same string).
    public static func canonicalBase64(_ s: String) -> Data? {
        guard let d = Data(base64Encoded: s), d.base64EncodedString() == s else { return nil }
        return d
    }

    // MARK: - Frame

    public struct Frame: Equatable, Sendable {
        public let messageType: UInt8
        public let sessionId: String
        public let body: Data
    }

    /// NUL "olm1." ‖ t ‖ "." ‖ sessionId ‖ "." ‖ base64(body)
    public static func encodeFrame(_ f: Frame) -> Data {
        var out = Data(magic)
        out.append(Data("\(f.messageType).\(f.sessionId).\(f.body.base64EncodedString())".utf8))
        return out
    }

    public static func isFrame(_ data: Data) -> Bool {
        data.count >= magic.count && Array(data.prefix(magic.count)) == magic
    }

    public static func decodeFrame(_ data: Data) -> Frame? {
        guard isFrame(data),
              let rest = String(data: data.dropFirst(magic.count), encoding: .utf8) else { return nil }
        let parts = rest.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0] == "0" || parts[0] == "1",
              !parts[1].isEmpty, parts[1].count <= 64,
              let body = canonicalBase64(String(parts[2])), !body.isEmpty else { return nil }
        return Frame(messageType: parts[0] == "0" ? 0 : 1, sessionId: String(parts[1]), body: body)
    }

    // MARK: - Inner plaintext

    /// What Olm encrypts: lp(relay type) ‖ payload. The relay type is bound inside the ratchet, so
    /// an outer key holder cannot relabel a chat row as a snapshot (v1 outer has no AAD).
    public static func inner(type: String, payload: Data) -> Data { lp(type) + payload }

    public static func splitInner(_ data: Data) -> (type: String, payload: Data)? {
        guard data.count >= 4 else { return nil }
        let b = [UInt8](data.prefix(4))
        let n = Int(b[0]) << 24 | Int(b[1]) << 16 | Int(b[2]) << 8 | Int(b[3])
        guard n <= 64, data.count >= 4 + n,
              let t = String(data: data.dropFirst(4).prefix(n), encoding: .utf8) else { return nil }
        return (t, Data(data.dropFirst(4 + n)))
    }

    // MARK: - App events

    /// Kind and extra of an app_event plaintext (AppEvent JSON). nil when it is not one.
    public static func appEventKind(_ plaintext: Data) -> (kind: String, extra: [String: String])? {
        guard let obj = try? JSONSerialization.jsonObject(with: plaintext) as? [String: Any],
              let kind = obj["kind"] as? String else { return nil }
        return (kind, obj["extra"] as? [String: String] ?? [:])
    }

    /// An AppEvent JSON the apps' outbox can carry ((same keys as the apps' `AppEvent`)).
    public static func appEventJSON(kind: String, extra: [String: String], eventID: String, timestamp: Double) -> Data {
        let obj: [String: Any] = ["eventID": eventID, "kind": kind, "extra": extra, "timestamp": timestamp]
        return (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? Data()
    }
}

/// Which pairing key binds the identity: K, or K2 once the pair is on the in-person key.
public enum OlmTier: String, Codable, Sendable {
    case k
    case k2
}

/// The `olm_keys` announcement: a phone's Olm identity and fallback key, MAC'd under the pairing key.
public struct OlmKeys: Equatable, Sendable {
    public var gen: Int64
    public var ik: Data
    public var sk: Data
    public var fk: Data
    public var tier: OlmTier
    public var reply: Bool
    public var reset: Bool
    public var mac: String

    /// lp(label) ‖ lp(pairingId) ‖ lp(senderRole) ‖ lp(tier) ‖ lp(gen) ‖ lp(ik) ‖ lp(sk) ‖ lp(fk) ‖
    /// lp(reply) ‖ lp(reset), keys as standard base64, flags "0"/"1".
    public func macInput(pairingId: String, senderRole: String) -> Data {
        var d = OlmWire.lp(OlmWire.keysLabel)
        for s in [pairingId, senderRole, tier.rawValue, String(gen), ik.base64EncodedString(),
                  sk.base64EncodedString(), fk.base64EncodedString(), reply ? "1" : "0", reset ? "1" : "0"] {
            d.append(OlmWire.lp(s))
        }
        return d
    }

    public static func signed(gen: Int64, ik: Data, sk: Data, fk: Data, tier: OlmTier, reply: Bool, reset: Bool,
                              pairingId: String, senderRole: String, pairingKey: Data) -> OlmKeys {
        var k = OlmKeys(gen: gen, ik: ik, sk: sk, fk: fk, tier: tier, reply: reply, reset: reset, mac: "")
        k.mac = OlmWire.hmac(OlmWire.bindingKey(tier: tier, pairingKey: pairingKey),
                             k.macInput(pairingId: pairingId, senderRole: senderRole)).base64EncodedString()
        return k
    }

    /// True when `mac` verifies under `pairingKey` for this tier, from `senderRole`.
    public func verifies(pairingId: String, senderRole: String, pairingKey: Data) -> Bool {
        guard let given = OlmWire.canonicalBase64(mac) else { return false }
        let expected = OlmWire.hmac(OlmWire.bindingKey(tier: tier, pairingKey: pairingKey),
                                    macInput(pairingId: pairingId, senderRole: senderRole))
        return OlmWire.constantTimeEqual(given, expected)
    }

    public var extra: [String: String] {
        ["v": "1", "gen": String(gen), "ik": ik.base64EncodedString(), "sk": sk.base64EncodedString(),
         "fk": fk.base64EncodedString(), "tier": tier.rawValue, "reply": reply ? "1" : "0",
         "reset": reset ? "1" : "0", "mac": mac]
    }

    /// Strict parse: every field present, keys exactly 32 bytes, flags "0"/"1", gen a positive integer.
    public init?(extra e: [String: String]) {
        guard e["v"] == "1",
              let genS = e["gen"], let gen = Int64(genS), gen > 0, String(gen) == genS,
              let ik = e["ik"].flatMap(OlmWire.canonicalBase64), ik.count == 32,
              let sk = e["sk"].flatMap(OlmWire.canonicalBase64), sk.count == 32,
              let fk = e["fk"].flatMap(OlmWire.canonicalBase64), fk.count == 32,
              let tier = e["tier"].flatMap(OlmTier.init(rawValue:)),
              let reply = e["reply"], reply == "0" || reply == "1",
              let reset = e["reset"], reset == "0" || reset == "1",
              let mac = e["mac"] else { return nil }
        self.init(gen: gen, ik: ik, sk: sk, fk: fk, tier: tier, reply: reply == "1", reset: reset == "1", mac: mac)
    }

    init(gen: Int64, ik: Data, sk: Data, fk: Data, tier: OlmTier, reply: Bool, reset: Bool, mac: String) {
        self.gen = gen; self.ik = ik; self.sk = sk; self.fk = fk
        self.tier = tier; self.reply = reply; self.reset = reset; self.mac = mac
    }
}
