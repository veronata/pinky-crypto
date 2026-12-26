// SPDX-License-Identifier: Apache-2.0
//
// Copied from the iOS apps (`KeyInLink.swift`; in store releases since 2026-12-21). Everything from the top of the file down to, not including, the "Show my code"
// window: that part (`PairCheckWindow`, `PairCheck`) is app UI state kept in UserDefaults.
// No other edits.

import Foundation
import CryptoKit
import Security

// BEGIN COPY swift-keyinlink
// MARK: - Key-in-link pairing (spec/CORE-SPEC.md §3)
//
// The Swift twin of the REFERENCE `ts/src/keyInLink.ts`; byte layouts are pinned in its header and
// checked against the shared vector `vectors/key-in-link-vectors.json` (KeyInLinkVectorTests, which
// read the file in place). Nothing here talks to the network or the keychain.
//
//   Invite fragment   https://pinkybond.app/pair?session=<id>[&via=qr]#k=<K>&t=<T>[&s=<S>]
//                     K = base64url-no-pad(initiator X25519 public key, 32 bytes)  43 chars
//                     T = base64url-no-pad(fresh invite token, 16 bytes)           22 chars
//                     S = base64url-no-pad(in-person secret, 32 bytes)             43 chars, ONLY on the
//                         QR code (never on a shared link); stored, not used for any key yet (psk_v2),
//                         not in the key proof. A malformed / repeated `s` is dropped, never fatal.
//   Key proof         HMAC-SHA256(key = T, "PinkyPair-v1" ‖ u32be(len sid) ‖ sid ‖ u32be(32) ‖ initiatorPub
//                     ‖ u32be(32) ‖ responderPub), standard base64 WITH padding (44 chars)
//   Check QR          "pinkypair-check:" + base64url-no-pad(HKDF-SHA256(sessionKey, salt "PinkyPair-Check-v1", 16))
//
// "initiator" / "responder" are roles, not apps: whoever MADE the invite is the initiator (spec §3.7).
// A fragment, token or proof is never logged: log `KeyInLink.redacted(_:)` of anything that may hold one.

/// What the invite fragment carries, parsed and validated.
public struct InviteKeyFragment: Equatable, Sendable, CustomStringConvertible {
    /// The initiator's raw 32-byte X25519 public key.
    public let initiatorPublicKey: Data
    /// The 16 random bytes only the two phones hold.
    public let token: Data
    /// `s`: 32 random bytes that only the QR code carries (the two phones were together). nil on a
    /// shared link, an old inviter's QR, or when the `s` was malformed. Stored, not used yet (psk_v2).
    public let inPersonSecret: Data?

    public init?(initiatorPublicKey: Data, token: Data, inPersonSecret: Data? = nil) {
        guard initiatorPublicKey.count == KeyInLink.publicKeyBytes, token.count == KeyInLink.tokenBytes,
              inPersonSecret.map({ $0.count == KeyInLink.inPersonSecretBytes }) ?? true else { return nil }
        self.initiatorPublicKey = initiatorPublicKey
        self.token = token
        self.inPersonSecret = inPersonSecret
    }

    /// "#k=<K>&t=<T>", exactly as appended to an invite link. NEVER carries `s`: this is what the shared
    /// link and every app-private record use.
    public var fragment: String {
        "#k=\(KeyInLink.base64URL(initiatorPublicKey))&t=\(KeyInLink.base64URL(token))"
    }

    /// The QR code's fragment: `fragment` plus `&s=<S>` when this carries an in-person secret.
    public var qrFragment: String {
        fragment + (inPersonSecret.map { "&s=\(KeyInLink.base64URL($0))" } ?? "")
    }

    /// The same key and token without the in-person secret (a pasted / typed path is not in person).
    public var withoutInPersonSecret: InviteKeyFragment {
        inPersonSecret == nil ? self : InviteKeyFragment(initiatorPublicKey: initiatorPublicKey, token: token)!
    }

    /// Never prints the token or the secret: a stray log of this value must not leak them.
    public var description: String { "InviteKeyFragment(…)" }
}

public enum KeyInLink {
    public static let keyProofLabel = "PinkyPair-v1"
    public static let checkSalt = "PinkyPair-Check-v1"
    public static let checkPrefix = "pinkypair-check:"
    public static let publicKeyBytes = 32
    public static let tokenBytes = 16
    public static let keyProofBytes = 32
    public static let inPersonSecretBytes = 32

    // MARK: base64

    public static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Strict base64url without padding → exactly `length` bytes; nil otherwise. Non-canonical
    /// trailing bits are refused (two strings must never mean one key).
    public static func fromBase64URLExact(_ s: String, length: Int) -> Data? {
        let chars = Int((Double(length * 4) / 3).rounded(.up))
        guard s.utf8.count == chars,
              s.utf8.allSatisfy({ isAlnum($0) || $0 == UInt8(ascii: "-") || $0 == UInt8(ascii: "_") }) else { return nil }
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.utf8.count % 4 != 0 { t += "=" }
        guard let out = Data(base64Encoded: t), out.count == length, base64URL(out) == s else { return nil }
        return out
    }

    /// Strict standard base64 WITH padding → exactly `length` bytes; nil otherwise.
    public static func fromBase64Exact(_ s: String, length: Int) -> Data? {
        let chars = 4 * ((length + 2) / 3)
        guard s.utf8.count == chars else { return nil }
        let body = s.utf8.prefix { $0 != UInt8(ascii: "=") }
        let padding = s.utf8.count - body.count
        guard padding <= 2,
              s.utf8.dropFirst(body.count).allSatisfy({ $0 == UInt8(ascii: "=") }),
              body.allSatisfy({ isAlnum($0) || $0 == UInt8(ascii: "+") || $0 == UInt8(ascii: "/") }),
              let out = Data(base64Encoded: s), out.count == length, out.base64EncodedString() == s else { return nil }
        return out
    }

    private static func isAlnum(_ c: UInt8) -> Bool {
        (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A)
    }

    // MARK: 1. Fragment

    /// A fresh 16-byte invite token from the system CSPRNG.
    public static func newToken() -> Data {
        var bytes = [UInt8](repeating: 0, count: tokenBytes)
        let status = SecRandomCopyBytes(kSecRandomDefault, tokenBytes, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        return Data(bytes)
    }

    /// A fresh 32-byte in-person secret (the QR's `s`) from the system CSPRNG.
    public static func newInPersonSecret() -> Data {
        var bytes = [UInt8](repeating: 0, count: inPersonSecretBytes)
        let status = SecRandomCopyBytes(kSecRandomDefault, inPersonSecretBytes, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        return Data(bytes)
    }

    /// Parse "#k=…&t=…[&s=…]" (the "#" optional). Unknown params are ignored (not even decoded), values
    /// are percent-decoded once, `k` and `t` must each appear exactly once. nil ⇒ pair as an old client
    /// ("not checked"). `s` is optional: absent, repeated or not exactly 32 canonical bytes ⇒ dropped.
    public static func parseFragment(_ fragment: String) -> InviteKeyFragment? {
        guard fragment.utf8.count <= 2048 else { return nil }
        let body = fragment.hasPrefix("#") ? String(fragment.dropFirst()) : fragment
        var k: String?, t: String?, s: String?, kSeen = 0, tSeen = 0, sSeen = 0
        for part in body.split(separator: "&", omittingEmptySubsequences: false) {
            guard let eq = part.firstIndex(of: "=") else { continue }
            let name = part[..<eq]
            guard name == "k" || name == "t" || name == "s" else { continue }
            let value = String(part[part.index(after: eq)...]).removingPercentEncoding
            switch name {
            case "k": guard let value else { return nil }; k = value; kSeen += 1
            case "t": guard let value else { return nil }; t = value; tSeen += 1
            default: s = value; sSeen += 1 // a broken escape leaves nil: dropped below
            }
        }
        guard kSeen == 1, tSeen == 1, let k, let t,
              let key = fromBase64URLExact(k, length: publicKeyBytes),
              let token = fromBase64URLExact(t, length: tokenBytes) else { return nil }
        let secret = sSeen == 1 ? s.flatMap { fromBase64URLExact($0, length: inPersonSecretBytes) } : nil
        return InviteKeyFragment(initiatorPublicKey: key, token: token, inPersonSecret: secret)
    }

    /// The fragment of a whole invite link (text after the first "#"), parsed; nil if none or bad.
    public static func parseFragment(fromLink link: String) -> InviteKeyFragment? {
        guard let hash = link.firstIndex(of: "#") else { return nil }
        return parseFragment(String(link[link.index(after: hash)...]))
    }

    public static func parseFragment(from url: URL) -> InviteKeyFragment? {
        parseFragment(fromLink: url.absoluteString)
    }

    /// The fragment of the invite link inside pasted / scanned text ("Or open this link: https://…#k=…&t=…."):
    /// the first pairing link in the text, cut at whitespace, with sentence punctuation after it dropped
    /// (none of it is in the base64url alphabet). nil when the text carries no valid fragment.
    public static func parseFragment(inText text: String) -> InviteKeyFragment? {
        let pattern = #"(?:https?|pinkybond|pinkybloom)://\S*[?&](?:session|code)=[^\s&#]+\S*"#
        let link = text.range(of: pattern, options: .regularExpression).map { String(text[$0]) } ?? text
        guard link.contains("#") else { return nil }
        let trimmed = String(link.reversed().drop { ".,;:!?)]}>'\"»”’".contains($0) }.reversed())
        return parseFragment(fromLink: trimmed)
    }

    /// `link` with the key fragment appended (any fragment already on it replaced). Never adds `s`
    /// (that is `qrFragment`, for the QR code only).
    public static func link(_ link: String, with fragment: InviteKeyFragment?) -> String {
        guard let fragment else { return link }
        let base = link.firstIndex(of: "#").map { String(link[..<$0]) } ?? link
        return base + fragment.fragment
    }

    /// For logs: everything from the first "#" replaced, so a key or token never reaches a log line.
    public static func redacted(_ text: String) -> String {
        guard let hash = text.firstIndex(of: "#") else { return text }
        return String(text[..<hash]) + "#…"
    }

    // MARK: 2. Key proof

    private static func u32be(_ n: Int) -> Data {
        let v = UInt32(n)
        return Data([UInt8(v >> 24 & 0xFF), UInt8(v >> 16 & 0xFF), UInt8(v >> 8 & 0xFF), UInt8(v & 0xFF)])
    }

    /// The exact bytes the proof's HMAC covers. nil when a key is not 32 bytes.
    public static func keyProofMessage(sessionID: String, initiatorPublicKey: Data, responderPublicKey: Data) -> Data? {
        guard initiatorPublicKey.count == publicKeyBytes, responderPublicKey.count == publicKeyBytes else { return nil }
        let sid = Data(sessionID.utf8)
        var msg = Data(keyProofLabel.utf8)
        msg += u32be(sid.count); msg += sid
        msg += u32be(initiatorPublicKey.count); msg += initiatorPublicKey
        msg += u32be(responderPublicKey.count); msg += responderPublicKey
        return msg
    }

    public static func keyProofBytes(token: Data, sessionID: String, initiatorPublicKey: Data, responderPublicKey: Data) -> Data? {
        guard token.count == tokenBytes,
              let msg = keyProofMessage(sessionID: sessionID, initiatorPublicKey: initiatorPublicKey,
                                        responderPublicKey: responderPublicKey) else { return nil }
        return Data(HMAC<SHA256>.authenticationCode(for: msg, using: SymmetricKey(data: token)))
    }

    /// The proof as sent with `relay:completePairingSession { keyProof }`: standard base64, padded.
    public static func keyProof(token: Data, sessionID: String, initiatorPublicKey: Data, responderPublicKey: Data) -> String? {
        keyProofBytes(token: token, sessionID: sessionID, initiatorPublicKey: initiatorPublicKey,
                      responderPublicKey: responderPublicKey)?.base64EncodedString()
    }

    /// Initiator side: does the proof the server relayed match the responder key the server relayed?
    /// Constant-time over the 32 bytes. A malformed proof is `false`.
    public static func verifyKeyProof(_ proof: String, token: Data, sessionID: String,
                                      initiatorPublicKey: Data, responderPublicKey: Data) -> Bool {
        guard let given = fromBase64Exact(proof, length: keyProofBytes),
              let want = keyProofBytes(token: token, sessionID: sessionID, initiatorPublicKey: initiatorPublicKey,
                                       responderPublicKey: responderPublicKey) else { return false }
        return constantTimeEqual(given, want)
    }

    static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) { diff |= x ^ y }
        return diff == 0
    }

    // MARK: 3. Check QR

    /// "pinkypair-check:<22 chars>" from the stored 32-byte session key (PinkyCrypto.deriveSharedSecret).
    public static func checkPayload(sessionKey: Data) -> String? {
        guard sessionKey.count == 32 else { return nil }
        let derived = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: sessionKey),
                                             salt: Data(checkSalt.utf8), info: Data(), outputByteCount: 16)
        return checkPrefix + base64URL(derived.withUnsafeBytes { Data($0) })
    }

    /// Is this scanned text a well-formed check payload?
    public static func isCheckPayload(_ s: String) -> Bool {
        s.hasPrefix(checkPrefix) && fromBase64URLExact(String(s.dropFirst(checkPrefix.count)), length: 16) != nil
    }

    /// What a scan of the partner's check QR means for this phone's own session key.
    public enum CheckScan: Equatable, Sendable {
        /// Same value: both phones hold the same secret, nobody is in between.
        case match
        /// A check QR with a different value: these phones are not securely connected.
        case mismatch
        /// Not a check QR at all (an invite link, anything else): say nothing about the pairing.
        case notACheckCode
    }

    public static func compareCheck(scanned: String, sessionKey: Data) -> CheckScan {
        let text = scanned.trimmingCharacters(in: .whitespacesAndNewlines)
        guard isCheckPayload(text) else { return .notACheckCode }
        guard let own = checkPayload(sessionKey: sessionKey) else { return .mismatch }
        return constantTimeEqual(Data(text.utf8), Data(own.utf8)) ? .match : .mismatch
    }
}

// MARK: - In-person secret, as stored (KEY-IN-LINK-SPEC §3.9)

/// The QR's `s` as a paired phone keeps it (`KeychainService.inPersonSecret(forPairingID:)`). Not used
/// for any key yet: FORWARD-SECRECY-DESIGN §3 (`psk_v2`) will mix it in, and confirm then that both
/// phones hold the same one.
public struct InPersonSecret: Equatable, Sendable, CustomStringConvertible {
    public enum Role: String, Sendable {
        /// This phone made the invite and showed the QR that carried it.
        case offered
        /// This phone read it from the partner's QR (in-app scan, or the Camera app's link).
        case received
    }

    public let secret: Data
    public let role: Role

    public init(secret: Data, role: Role) {
        self.secret = secret
        self.role = role
    }

    public var description: String { "InPersonSecret(role: \(role.rawValue))" }
}

// MARK: - The decisions both roles make (pure, so both apps and the tests share them)

public enum KeyInLinkDecision {
    /// Responder (he took her link, or she took his): what to do with the key the server served.
    public enum Responder: Equatable, Sendable {
        /// No usable fragment: pair as today, send no proof (the pair is "not checked").
        case pairUnchecked
        /// The server's key is the one in the link: pair with it and send this proof.
        case pairWithProof(keyProof: String)
        /// The server's key is NOT the one in the link: stop (`pairing_failed status=key_mismatch`).
        case keyMismatch
    }

    public static func responder(fragment: InviteKeyFragment?, serverInitiatorKey: Data, sessionID: String,
                                 ownPublicKey: Data) -> Responder {
        guard let fragment else { return .pairUnchecked }
        guard KeyInLink.constantTimeEqual(fragment.initiatorPublicKey, serverInitiatorKey) else { return .keyMismatch }
        guard let proof = KeyInLink.keyProof(token: fragment.token, sessionID: sessionID,
                                             initiatorPublicKey: fragment.initiatorPublicKey,
                                             responderPublicKey: ownPublicKey) else { return .pairUnchecked }
        return .pairWithProof(keyProof: proof)
    }

    /// Initiator (she made the invite, or he did): may the accepted invite be finalized, and is it checked?
    public enum Initiator: Equatable, Sendable {
        /// Finalize. `checked`: the proof matched the responder key the server served.
        case finalize(checked: Bool)
        /// A proof that does not match: do not finalize, send nothing (`pairing_failed status=key_mismatch`).
        case keyMismatch
    }

    /// - Parameters:
    ///   - token: this invite's token, nil when the phone has none (an invite made before this shipped).
    ///   - responderKeyProof: `getPairingSession`'s `responderKeyProof`, nil when he sent none.
    public static func initiator(token: Data?, responderKeyProof: String?, sessionID: String,
                                 ownPublicKey: Data, responderPublicKey: Data) -> Initiator {
        // No proof (old app on the other side, or a typed code) or no token: as today, not checked.
        guard let token, let responderKeyProof else { return .finalize(checked: false) }
        return KeyInLink.verifyKeyProof(responderKeyProof, token: token, sessionID: sessionID,
                                        initiatorPublicKey: ownPublicKey, responderPublicKey: responderPublicKey)
            ? .finalize(checked: true) : .keyMismatch
    }
}
// END COPY swift-keyinlink
