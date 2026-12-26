// SPDX-License-Identifier: Apache-2.0
//
// From the iOS apps (`CallFrameKeys.swift`; in store releases since 2026-12-21). Comments name paths in this repository.

import Foundation
import CryptoKit

/// Call frame encryption keys: the Swift mirror of the TypeScript reference `ts/src/callFrames.ts` and of
/// Kotlin `CallFrameKeys`. Design: spec/FORWARD-SECRECY-DESIGN.md §11. Shared vectors:
/// vectors/call-frame-vectors.json (`CallFrameVectorTests`).
///
/// ```
/// KS        = K ‖ s                                   (K first, the order psk_v2 uses)
/// frameKey  = HKDF-SHA256(KS, salt "PinkyCall-frame-v1", info callId ‖ "|" ‖ senderRole, 32)
/// macKey    = HKDF-SHA256(KS, salt "PinkyCall-frame-v1", info "offer-mac", 32)
/// pinTag    = HKDF-SHA256(KS, salt "PinkyCall-frame-v1", info "pin", 16)
/// frameMac  = base64(HMAC-SHA256(macKey, "calls_frame_v1|" ‖ kind ‖ "|" ‖ callId ‖ "|" ‖ role ‖ "|" ‖ base64(fingerprint)))
/// ```
///
/// `s` is the in-person secret ONLY once both phones confirmed they hold the same one
/// (psk_v2's active secret once the partner proved it holds it). Nothing here is ever logged, stored or sent; `frameKey` goes
/// straight into WebRTC's frame cryptor key provider.
public enum CallFrameKeys {
    public static let salt = "PinkyCall-frame-v1"
    public static let capability = "calls_frame_v1"
    /// The value of a description's `frame` field.
    public static let modeV1 = "v1"
    /// AES-256-GCM: the key size the key provider is created with (bits).
    public static let cipherKeyBits = 256
    public static let cipherKeyBytes = 32
    static let roles: Set<String> = ["bloom", "bond"]
    static let kinds: Set<String> = ["offer", "answer"]

    /// K ‖ s, or nil unless both are exactly 32 bytes.
    static func ikm(sessionKey: Data, secret: Data) -> Data? {
        guard sessionKey.count == 32, secret.count == 32 else { return nil }
        return sessionKey + secret
    }

    /// Every call-frame key comes from psk_v2's K2 = HKDF(K ‖ s, "PinkyBond-v2-psk") (`ikm` is K ‖ s).
    private static func hkdf(_ ikm: Data, info: String, length: Int) -> Data {
        let k2 = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm),
                                        salt: Data("PinkyBond-v2-psk".utf8), info: Data(),
                                        outputByteCount: 32)
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: k2,
                                         salt: Data(salt.utf8), info: Data(info.utf8),
                                         outputByteCount: length)
        return key.withUnsafeBytes { Data($0) }
    }

    /// Key material for frames SENT by `senderRole` in `callID`; nil on bad input.
    public static func frameKey(sessionKey: Data, secret: Data, callID: String, senderRole: String) -> Data? {
        guard let m = ikm(sessionKey: sessionKey, secret: secret), !callID.isEmpty,
              roles.contains(senderRole) else { return nil }
        return hkdf(m, info: "\(callID)|\(senderRole)", length: 32)
    }

    public static func macKey(sessionKey: Data, secret: Data) -> Data? {
        ikm(sessionKey: sessionKey, secret: secret).map { hkdf($0, info: "offer-mac", length: 32) }
    }

    /// Names "this pairing with this s" in the local downgrade pin (``CallFramePin``).
    public static func pinTag(sessionKey: Data, secret: Data) -> Data? {
        ikm(sessionKey: sessionKey, secret: secret).map { hkdf($0, info: "pin", length: 16) }
    }

    static func macMessage(kind: String, callID: String, senderRole: String, fingerprint: String) -> Data {
        Data("\(capability)|\(kind)|\(callID)|\(senderRole)|\(Data(fingerprint.utf8).base64EncodedString())".utf8)
    }

    /// The `frameMac` a sender attaches to its offer or answer; nil on bad input.
    public static func frameMac(sessionKey: Data, secret: Data, kind: String, callID: String,
                                senderRole: String, fingerprint: String) -> String? {
        guard let key = macKey(sessionKey: sessionKey, secret: secret), kinds.contains(kind),
              !callID.isEmpty, roles.contains(senderRole), !fingerprint.isEmpty else { return nil }
        let mac = HMAC<SHA256>.authenticationCode(
            for: macMessage(kind: kind, callID: callID, senderRole: senderRole, fingerprint: fingerprint),
            using: SymmetricKey(data: key))
        return Data(mac).base64EncodedString()
    }

    /// Receiver side: canonical base64 of exactly 32 bytes, constant-time, and never our own role.
    public static func verifyFrameMac(_ mac: String?, sessionKey: Data, secret: Data, kind: String,
                                      callID: String, senderRole: String, ownRole: String,
                                      fingerprint: String) -> Bool {
        guard senderRole != ownRole, let mac, let got = Data(base64Encoded: mac), got.count == 32,
              got.base64EncodedString() == mac,
              let want = frameMac(sessionKey: sessionKey, secret: secret, kind: kind, callID: callID,
                                  senderRole: senderRole, fingerprint: fingerprint),
              let w = Data(base64Encoded: want) else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(got, w) { diff |= x ^ y }
        return diff == 0
    }

    /// What webrtc-sdk's FrameCryptor derives from ``frameKey(sessionKey:secret:callID:senderRole:)``
    /// (key provider in HKDF mode, key size 256, ratchet salt = ``salt``, info = its fixed 128 zero
    /// bytes): the AES-256-GCM key. Only for the vectors and for anyone checking a captured frame;
    /// the app never computes it itself.
    public static func cipherKey(frameKey: Data) -> Data {
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: frameKey),
                                         salt: Data(salt.utf8), info: Data(count: 128),
                                         outputByteCount: cipherKeyBytes)
        return key.withUnsafeBytes { Data($0) }
    }
}

/// Whether a call's media frames are encrypted with the in-person key, decided by the first
/// offer/answer exchange and never changed after it. The Swift mirror of the reference
/// `negotiate` (ts/src/callFrames.ts) and of Kotlin `CallFrameNegotiation`; the shared
/// vectors' `negotiation` table runs on all three.
public struct CallFrameNegotiation: Sendable, Equatable {
    public enum Mode: String, Sendable { case undecided, frame, plain }
    public enum Refusal: String, Sendable, Error {
        /// The partner's frame MAC did not verify: a different in-person secret, or forged.
        case mismatch
        /// A description without frames from a partner this pairing has already had a
        /// frame-encrypted call with, or after this call settled on frames.
        case downgrade
        /// Frames confirmed when we never asked: they would encrypt and we could not decrypt.
        case unexpected
    }
    public enum Outcome: Sendable, Equatable {
        case mode(Mode)
        case refuse(Refusal)
    }

    /// A confirmed in-person secret exists for this pairing.
    public let hasSecret: Bool
    /// This pairing, with this secret, already completed a frame-verified call.
    public let pinned: Bool
    public private(set) var mode: Mode = .undecided
    /// Our last offer carried the frame field.
    public private(set) var offered = false

    public init(hasSecret: Bool, pinned: Bool) {
        self.hasSecret = hasSecret
        self.pinned = pinned && hasSecret
    }

    /// The reference rule, as a pure function (the vectors call this directly).
    public static func decide(hasSecret: Bool, pinned: Bool, mode: Mode, incoming: CallSignal.Kind,
                              offered: Bool, frame: String?, macValid: Bool) -> Outcome {
        let present = frame == CallFrameKeys.modeV1
        let pinned = pinned && hasSecret
        if pinned && mode == .plain { return .refuse(.downgrade) }
        if incoming == .offer {
            if mode == .plain { return .mode(.plain) }
            if present {
                if !hasSecret { return mode == .frame ? .refuse(.mismatch) : .mode(.plain) }
                return macValid ? .mode(.frame) : .refuse(.mismatch)
            }
            return pinned || mode == .frame ? .refuse(.downgrade) : .mode(.plain)
        }
        if offered {
            if present { return macValid && hasSecret ? .mode(.frame) : .refuse(.mismatch) }
            return pinned || mode == .frame ? .refuse(.downgrade) : .mode(.plain)
        }
        return present ? .refuse(.unexpected) : .mode(.plain)
    }

    public static func offerCarriesFrame(mode: Mode, hasSecret: Bool) -> Bool {
        mode == .frame || (mode == .undecided && hasSecret)
    }

    public static func answerCarriesFrame(mode: Mode) -> Bool { mode == .frame }

    /// Whether the description we are about to send carries the frame field; records an offer's.
    public mutating func outgoing(_ kind: CallSignal.Kind) -> Bool {
        if kind == .offer {
            offered = Self.offerCarriesFrame(mode: mode, hasSecret: hasSecret)
            return offered
        }
        return Self.answerCarriesFrame(mode: mode)
    }

    /// Apply an incoming offer/answer. A refusal leaves the mode as it was (the call is ending).
    public mutating func incoming(_ kind: CallSignal.Kind, frame: String?, macValid: Bool) -> Outcome {
        let outcome = Self.decide(hasSecret: hasSecret, pinned: pinned, mode: mode, incoming: kind,
                                  offered: offered, frame: frame, macValid: macValid)
        if case .mode(let m) = outcome { mode = m }
        return outcome
    }
}
