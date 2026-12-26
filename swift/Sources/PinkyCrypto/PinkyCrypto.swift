// SPDX-License-Identifier: Apache-2.0
//
// Copied from the iOS apps (`PinkyCrypto.swift`, main), the `PinkyCrypto` struct only.
// Edits: `import os` and the five `Logger.data.error(...)` lines removed (logging);
// the app-data types that follow the struct in the source (QR payload, partner snapshot)
// are not crypto and are left out. The maintainers' drift check compares the region below
// with the app source, ignoring the removed Logger lines.

import Foundation
import CryptoKit

// BEGIN COPY swift-pinkycrypto
// MARK: - Pinky Crypto
/// Core cryptographic operations for PinkyBloom ↔ PinkyBond secure pairing.
///
/// Uses Apple's CryptoKit exclusively — no third-party crypto libraries.
/// - Curve25519 for key exchange (ECDH)
/// - AES-256-GCM for symmetric encryption
/// - HKDF-SHA256 for key derivation

public struct PinkyCrypto: Sendable {

    public init() {}

    // MARK: - Key Generation

    /// Generate a new Curve25519 key pair for pairing.
    /// Returns (privateKey raw data, publicKey raw data).
    public func generateKeyPair() -> (privateKey: Data, publicKey: Data) {
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        return (privateKey.rawRepresentation, privateKey.publicKey.rawRepresentation)
    }

    /// Derive the public key from a private key's raw representation.
    public func publicKey(from privateKeyData: Data) -> Data? {
        guard let privateKey = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKeyData) else {
            return nil
        }
        return privateKey.publicKey.rawRepresentation
    }

    // MARK: - Key Agreement

    /// Perform ECDH key agreement and derive a symmetric key.
    /// - Parameters:
    ///   - ownPrivateKeyData: Our private key raw representation.
    ///   - partnerPublicKeyData: Partner's public key raw representation.
    ///   - salt: HKDF salt string (e.g. "PinkyBond-v1").
    /// - Returns: The derived symmetric key data (32 bytes), or nil on failure.
    public func deriveSharedSecret(ownPrivateKeyData: Data, partnerPublicKeyData: Data,
                                   salt: String = "PinkyBond-v1") -> Data? {
        guard let privateKey = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: ownPrivateKeyData),
              let partnerPublicKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: partnerPublicKeyData),
              let sharedSecret = try? privateKey.sharedSecretFromKeyAgreement(with: partnerPublicKey) else {
            return nil
        }

        // A low-order partner key (all zeros, one, the order-8 points, p - 1, ...) makes the raw X25519
        // output all zeros: a key anyone can compute. CryptoKit refuses it today, but swift-crypto on
        // Linux does not, so the check is ours and does not depend on the library (RFC 7748 §6.1).
        guard !sharedSecret.withUnsafeBytes({ Self.isAllZero($0) }) else {
            return nil
        }

        guard let saltData = salt.data(using: .utf8) else {
            return nil
        }

        let symmetricKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: saltData,
            sharedInfo: Data(),
            outputByteCount: 32
        )

        return symmetricKey.withUnsafeBytes { Data($0) }
    }

    /// True when every byte is zero. Constant time: it reads every byte and branches only on the result.
    static func isAllZero(_ bytes: UnsafeRawBufferPointer) -> Bool {
        var acc: UInt8 = 0
        for b in bytes { acc |= b }
        return acc == 0
    }

    /// Generate a pairing ID from two public keys (hash of sorted concatenation).
    /// Returns a 32-character hex string.
    public func generatePairingID(ownPublicKey: Data, partnerPublicKey: Data) -> String {
        let sortedKeys = [ownPublicKey, partnerPublicKey].sorted { $0.lexicographicallyPrecedes($1) }
        let combinedKeys = sortedKeys[0] + sortedKeys[1]
        let hash = SHA256.hash(data: combinedKeys)
        return hash.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Encryption / Decryption

    /// Encrypt data using AES-256-GCM with the given symmetric key.
    /// Returns the sealed box as combined data (nonce + ciphertext + tag), or nil on failure.
    public func encrypt(_ plaintext: Data, using keyData: Data) -> Data? {
        let key = SymmetricKey(data: keyData)
        guard let sealedBox = try? AES.GCM.seal(plaintext, using: key) else {
            return nil
        }
        return sealedBox.combined
    }

    /// Decrypt data using AES-256-GCM with the given symmetric key.
    /// Returns the plaintext, or nil on failure.
    public func decrypt(_ encryptedData: Data, using keyData: Data) -> Data? {
        let key = SymmetricKey(data: keyData)
        guard let sealedBox = try? AES.GCM.SealedBox(combined: encryptedData),
              let decrypted = try? AES.GCM.open(sealedBox, using: key) else {
            return nil
        }
        return decrypted
    }

    /// Encrypt a string message. Returns base64-encoded ciphertext.
    public func encryptMessage(_ message: String, using keyData: Data) -> String? {
        guard let data = message.data(using: .utf8),
              let encrypted = encrypt(data, using: keyData) else { return nil }
        return encrypted.base64EncodedString()
    }

    /// Decrypt a base64-encoded ciphertext message.
    public func decryptMessage(_ base64Ciphertext: String, using keyData: Data) -> String? {
        guard let data = Data(base64Encoded: base64Ciphertext),
              let decrypted = decrypt(data, using: keyData) else { return nil }
        return String(data: decrypted, encoding: .utf8)
    }

    // MARK: - Relay Auth (proof-of-possession)

    /// Derive the relay-auth HMAC key from the ECDH shared secret. Both paired devices derive the
    /// identical key; the server stores it (registered once) and uses it only to verify that a
    /// caller possesses the shared secret — it is NEVER used to encrypt content. Domain-separated
    /// from the message key and the verification code via a distinct salt.
    public func deriveRelayAuthKey(from sharedSecret: Data) -> Data {
        let key = SymmetricKey(data: sharedSecret)
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: key,
            salt: Data("PinkyBloom-RelayAuth-v1".utf8),
            info: Data(),
            outputByteCount: 32
        )
        return derived.withUnsafeBytes { Data($0) }
    }

    /// HMAC-SHA256 of `message` (UTF-8) under `keyData`, base64-encoded. Used to sign relay calls.
    public func relayAuthMAC(message: String, keyData: Data) -> String {
        let mac = HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: SymmetricKey(data: keyData))
        return Data(mac).base64EncodedString()
    }

    /// Lowercase hex SHA-256 of a string, matching the server's `sha256Hex` (for relay arg digests).
    public func sha256Hex(_ string: String) -> String {
        SHA256.hash(data: Data(string.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Per-Call Forward Secrecy

    /// Authenticate a per-call public value (an ephemeral key, or later a DTLS
    /// fingerprint) with the LONG-TERM pairing secret.
    ///
    /// Why the pairing secret and not the relay-auth key: the server *stores*
    /// the relay-auth key in order to verify relay calls, so a compromised
    /// server could forge anything MAC'd with it — including substituting its
    /// own ephemeral key and reading the call. The pairing secret never leaves
    /// the two devices, so a MAC under it is the one thing the server cannot
    /// fake. Bound to `callID` and `role` so a value cannot be replayed into a
    /// different call or reflected back at its sender.
    public func callKeyExchangeMAC(publicValue: Data, callID: String, role: String,
                                   sharedSecret: Data) -> String {
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: sharedSecret),
            salt: Data("PinkyBloom-CallKeyExchange-v1".utf8),
            info: Data(),
            outputByteCount: 32
        )
        let message = "\(callID)|\(role)|\(publicValue.base64EncodedString())"
        let mac = HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: key)
        return Data(mac).base64EncodedString()
    }

    /// Constant-time verification of [callKeyExchangeMAC].
    public func verifyCallKeyExchangeMAC(_ mac: String, publicValue: Data, callID: String,
                                         role: String, sharedSecret: Data) -> Bool {
        let expected = callKeyExchangeMAC(publicValue: publicValue, callID: callID,
                                          role: role, sharedSecret: sharedSecret)
        guard let a = Data(base64Encoded: expected), let b = Data(base64Encoded: mac),
              a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) { diff |= x ^ y }
        return diff == 0
    }

    // MARK: - Verification Code

    /// Derive a 6-digit verification code (a short authentication string) from the ECDH **shared
    /// secret**. Both partners derive the same code independently and compare it out-of-band (phone
    /// call, in person) to confirm there is no man-in-the-middle.
    ///
    /// This is deliberately derived from the shared secret — which a MITM cannot make match on both
    /// sides — rather than from the public keys (which a MITM substitutes, so a public-key
    /// "fingerprint" would match on both phones even under attack). 6 digits (~20 bits) makes an
    /// online MITM's odds of guessing a matching code ~1-in-a-million per attempt, versus 1-in-10k
    /// for the previous 4-digit code.
    ///
    /// Uses HKDF-SHA256 with a dedicated salt distinct from the encryption key.
    public func deriveVerificationCode(from sharedSecret: Data) -> String {
        let key = SymmetricKey(data: sharedSecret)
        let info = Data("PinkyBond-Verify-v1".utf8)

        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: key,
            salt: info,
            info: Data(),
            outputByteCount: 4
        )

        let bytes = derived.withUnsafeBytes { Array($0) }
        let number = (UInt32(bytes[0]) << 24) | (UInt32(bytes[1]) << 16) | (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
        let code = Int(number % 1_000_000)
        return String(format: "%06d", code)
    }
}
// END COPY swift-pinkycrypto
