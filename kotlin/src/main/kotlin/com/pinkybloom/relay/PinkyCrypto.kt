// SPDX-License-Identifier: Apache-2.0
//
// Copied from the Android apps (`PinkyCrypto.kt`, main).
// No edits.
// BEGIN COPY kotlin-pinkycrypto
package com.pinkybloom.relay

import com.google.crypto.tink.subtle.Hkdf
import com.google.crypto.tink.subtle.X25519
import java.security.GeneralSecurityException
import java.security.InvalidKeyException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Core cryptographic operations for PinkyBloom ↔ PinkyBond secure pairing.
 *
 * Kotlin mirror of `swift/Sources/PinkyCrypto/PinkyCrypto.swift` —
 * every operation here must stay byte-for-byte compatible with the iOS
 * implementation. The contract is pinned by the Swift-generated golden fixtures
 * (`vectors/interop-vectors-crypto.json`)
 * that this module's unit tests assert against.
 *
 * - Curve25519 (X25519) for key exchange, raw 32-byte keys
 * - AES-256-GCM for symmetric encryption (12-byte nonce, 16-byte tag, no AAD)
 * - HKDF-SHA256 for key derivation
 * - Base64 on the wire is always standard alphabet, padded
 */
object PinkyCrypto {

    /** HKDF salt for the message session key (mirrors `deriveSharedSecret`'s default). */
    const val SESSION_SALT: String = "PinkyBond-v1"

    /** HKDF salt for the relay proof-of-possession auth key. */
    const val RELAY_AUTH_SALT: String = "PinkyBloom-RelayAuth-v1"

    /** HKDF salt for the 6-digit out-of-band verification code. */
    const val VERIFY_SALT: String = "PinkyBond-Verify-v1"

    /** HKDF salt for the per-call LiveKit frame-encryption key. */

    private const val GCM_NONCE_BYTES = 12
    private const val GCM_TAG_BITS = 128

    /** A raw X25519 key pair: both sides are exactly 32 bytes. */
    class RawKeyPair(val privateKey: ByteArray, val publicKey: ByteArray)

    // ── Key generation ────────────────────────────────────────────────────

    /** Generate a new Curve25519 key pair for pairing (raw 32-byte halves). */
    fun generateKeyPair(): RawKeyPair {
        val privateKey = X25519.generatePrivateKey()
        return RawKeyPair(privateKey, X25519.publicFromPrivate(privateKey))
    }

    /**
     * Derive the public key from a private key's raw representation.
     * Mirrors `PinkyCrypto.publicKey(from:)`; returns null on invalid input.
     */
    fun publicKey(fromPrivate: ByteArray): ByteArray? = try {
        X25519.publicFromPrivate(fromPrivate)
    } catch (_: GeneralSecurityException) {
        null
    }

    // ── Key agreement ─────────────────────────────────────────────────────

    /**
     * Perform ECDH key agreement and derive a 32-byte symmetric key:
     * HKDF-SHA256(ikm = X25519 shared secret, salt = [salt], info = empty, L = 32).
     * Mirrors `PinkyCrypto.deriveSharedSecret(ownPrivateKeyData:partnerPublicKeyData:salt:)`.
     * Returns null on failure (invalid keys / low-order public key).
     *
     * A low-order partner key makes the raw X25519 output all zeros, a key anyone can compute.
     * Tink refuses it today; the explicit check below does not depend on that (RFC 7748 §6.1).
     */
    fun deriveSharedSecret(
        ownPrivateKey: ByteArray,
        partnerPublicKey: ByteArray,
        salt: String = SESSION_SALT,
    ): ByteArray? = try {
        val shared = X25519.computeSharedSecret(ownPrivateKey, partnerPublicKey)
        if (isAllZero(shared)) throw InvalidKeyException("X25519 produced an all-zero secret (low-order public key)")
        Hkdf.computeHkdf("HMACSHA256", shared, salt.toByteArray(Charsets.UTF_8), ByteArray(0), 32)
    } catch (_: GeneralSecurityException) {
        null
    }

    /** True when every byte is zero. Constant time: it reads every byte and branches only on the result. */
    internal fun isAllZero(bytes: ByteArray): Boolean {
        var acc = 0
        for (b in bytes) acc = acc or b.toInt()
        return acc == 0
    }

    /**
     * Generate a pairing ID from two public keys: SHA-256 of the two raw keys
     * concatenated in lexicographic (unsigned byte) order, first 16 bytes as
     * lowercase hex → 32 characters. Order-independent by construction.
     * Mirrors `PinkyCrypto.generatePairingID(ownPublicKey:partnerPublicKey:)`.
     */
    fun generatePairingID(ownPublicKey: ByteArray, partnerPublicKey: ByteArray): String {
        val (first, second) = if (lexicographicallyPrecedes(ownPublicKey, partnerPublicKey)) {
            ownPublicKey to partnerPublicKey
        } else {
            partnerPublicKey to ownPublicKey
        }
        val hash = MessageDigest.getInstance("SHA-256").digest(first + second)
        return toHex(hash.copyOfRange(0, 16))
    }

    // ── Encryption / decryption ───────────────────────────────────────────

    /**
     * Encrypt with AES-256-GCM under a random 12-byte nonce.
     * Returns the combined wire form `nonce ‖ ciphertext ‖ tag(16)` (no AAD),
     * matching CryptoKit's `AES.GCM.SealedBox.combined`. Null on failure.
     */
    fun encrypt(plaintext: ByteArray, key: ByteArray): ByteArray? = try {
        val nonce = ByteArray(GCM_NONCE_BYTES).also { SecureRandom().nextBytes(it) }
        encryptWithNonce(plaintext, key, nonce)
    } catch (_: GeneralSecurityException) {
        null
    }

    /**
     * Deterministic-nonce variant of [encrypt] — exists so the interop tests can
     * reproduce the fixture ciphertexts exactly. Production code must use
     * [encrypt] (random nonce) only.
     */
    internal fun encryptWithNonce(plaintext: ByteArray, key: ByteArray, nonce: ByteArray): ByteArray {
        require(nonce.size == GCM_NONCE_BYTES) { "GCM nonce must be $GCM_NONCE_BYTES bytes" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
        return nonce + cipher.doFinal(plaintext) // JCA appends the tag to the ciphertext
    }

    /**
     * Decrypt the combined wire form `nonce ‖ ciphertext ‖ tag(16)`.
     * Mirrors `PinkyCrypto.decrypt(_:using:)`; returns null on any failure
     * (short input, bad tag, wrong key).
     */
    fun decrypt(combined: ByteArray, key: ByteArray): ByteArray? {
        if (combined.size < GCM_NONCE_BYTES + GCM_TAG_BITS / 8) return null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val nonce = combined.copyOfRange(0, GCM_NONCE_BYTES)
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
            cipher.doFinal(combined, GCM_NONCE_BYTES, combined.size - GCM_NONCE_BYTES)
        } catch (_: GeneralSecurityException) {
            null
        }
    }

    /** Encrypt a UTF-8 string; returns standard padded Base64 of the combined form, or null. */
    fun encryptMessage(message: String, key: ByteArray): String? {
        val encrypted = encrypt(message.toByteArray(Charsets.UTF_8), key) ?: return null
        return Base64.getEncoder().encodeToString(encrypted)
    }

    /** Decrypt a Base64 combined ciphertext back to a UTF-8 string, or null. */
    fun decryptMessage(base64Ciphertext: String, key: ByteArray): String? {
        val combined = try {
            Base64.getDecoder().decode(base64Ciphertext)
        } catch (_: IllegalArgumentException) {
            return null
        }
        val decrypted = decrypt(combined, key) ?: return null
        return String(decrypted, Charsets.UTF_8)
    }

    // ── Relay auth (proof-of-possession) ──────────────────────────────────

    /**
     * Derive the relay-auth HMAC key from the session key:
     * HKDF-SHA256(ikm = sessionKey, salt = "PinkyBloom-RelayAuth-v1", info = empty, L = 32).
     * Never used to encrypt content — domain-separated from the message key.
     * Mirrors `PinkyCrypto.deriveRelayAuthKey(from:)`.
     */
    fun deriveRelayAuthKey(sessionKey: ByteArray): ByteArray =
        Hkdf.computeHkdf("HMACSHA256", sessionKey, RELAY_AUTH_SALT.toByteArray(Charsets.UTF_8), ByteArray(0), 32)

    // ── Relay auth ────────────────────────────────────────────────────────

    /**
     * HMAC-SHA256 of `message` (UTF-8) under `key`, standard padded Base64.
     * Used to sign relay calls. Mirrors `PinkyCrypto.relayAuthMAC(message:keyData:)`.
     */
    fun relayAuthMAC(message: String, key: ByteArray): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return Base64.getEncoder().encodeToString(mac.doFinal(message.toByteArray(Charsets.UTF_8)))
    }

    /**
     * Lowercase-hex SHA-256 of a UTF-8 string, matching the server's `sha256Hex`
     * (ts/src/relayAuth.ts) and `PinkyCrypto.sha256Hex(_:)`.
     */
    fun sha256Hex(input: String): String =
        toHex(MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8)))

    // ── Per-call forward secrecy ──────────────────────────────────────────

    /** HKDF salt for the per-call key-exchange authenticator. */
    const val CALL_KEY_EXCHANGE_SALT: String = "PinkyBloom-CallKeyExchange-v1"

    /**
     * Authenticate a per-call public value (an ephemeral key, or later a DTLS
     * fingerprint) with the LONG-TERM pairing secret.
     *
     * Deliberately NOT the relay-auth key: the server stores that in order to
     * verify relay calls, so a compromised server could forge anything signed
     * with it — including substituting its own ephemeral key and reading the
     * call. The pairing secret never leaves the two devices.
     *
     * Mirrors `PinkyCrypto.callKeyExchangeMAC(publicValue:callID:role:sharedSecret:)`.
     */
    fun callKeyExchangeMac(
        publicValue: ByteArray,
        callId: String,
        role: String,
        sessionKey: ByteArray,
    ): String {
        val key = Hkdf.computeHkdf(
            "HMACSHA256", sessionKey,
            CALL_KEY_EXCHANGE_SALT.toByteArray(Charsets.UTF_8), ByteArray(0), 32,
        )
        val message = "$callId|$role|${Base64.getEncoder().encodeToString(publicValue)}"
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }
        return Base64.getEncoder().encodeToString(mac.doFinal(message.toByteArray(Charsets.UTF_8)))
    }

    /** Constant-time verification of [callKeyExchangeMac]. */
    fun verifyCallKeyExchangeMac(
        mac: String,
        publicValue: ByteArray,
        callId: String,
        role: String,
        sessionKey: ByteArray,
    ): Boolean = try {
        val expected = Base64.getDecoder().decode(
            callKeyExchangeMac(publicValue, callId, role, sessionKey),
        )
        val given = Base64.getDecoder().decode(mac)
        // Canonical padded base64 only, as iOS requires (found by the shared vectors):
        // Java's decoder also takes unpadded input, which iOS refuses.
        Base64.getEncoder().encodeToString(given) == mac && MessageDigest.isEqual(expected, given)
    } catch (_: IllegalArgumentException) {
        false
    }

    // ── Verification code ─────────────────────────────────────────────────

    /**
     * Derive the 6-digit short-authentication-string from the session key:
     * HKDF-SHA256(salt = "PinkyBond-Verify-v1", L = 4) → big-endian u32 % 1e6,
     * zero-padded to 6 digits. Both partners derive it independently and compare
     * out-of-band to rule out a MITM. Mirrors `PinkyCrypto.deriveVerificationCode(from:)`.
     */
    fun deriveVerificationCode(sessionKey: ByteArray): String {
        val bytes = Hkdf.computeHkdf("HMACSHA256", sessionKey, VERIFY_SALT.toByteArray(Charsets.UTF_8), ByteArray(0), 4)
        val number = ((bytes[0].toLong() and 0xFF) shl 24) or
            ((bytes[1].toLong() and 0xFF) shl 16) or
            ((bytes[2].toLong() and 0xFF) shl 8) or
            (bytes[3].toLong() and 0xFF)
        return String.format(java.util.Locale.ROOT, "%06d", number % 1_000_000L)
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    /** Unsigned lexicographic byte comparison, mirroring Swift `Data.lexicographicallyPrecedes`. */
    private fun lexicographicallyPrecedes(a: ByteArray, b: ByteArray): Boolean {
        val n = minOf(a.size, b.size)
        for (i in 0 until n) {
            val ai = a[i].toInt() and 0xFF
            val bi = b[i].toInt() and 0xFF
            if (ai != bi) return ai < bi
        }
        return a.size < b.size
    }

    private fun toHex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) sb.append(String.format(java.util.Locale.ROOT, "%02x", b))
        return sb.toString()
    }
}

// END COPY kotlin-pinkycrypto
