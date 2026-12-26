// SPDX-License-Identifier: Apache-2.0
//
// Copied from the Android apps (`pairing/KeyInLink.kt`; in store releases since 2026-12-21).
// No edits.
// BEGIN COPY kotlin-keyinlink
package com.pinkybloom.relay.pairing

import com.google.crypto.tink.subtle.Hkdf
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Key-in-link pairing (spec/CORE-SPEC.md §3): the Kotlin mirror of the REFERENCE
 * `ts/src/keyInLink.ts`, byte for byte. Asserted against the shared vector
 * `vectors/key-in-link-vectors.json` (KeyInLinkVectorTest), as are TS and Swift.
 *
 *   fragment = "#k=" + b64url-nopad(initiatorPub 32) + "&t=" + b64url-nopad(token 16)
 *              [+ "&s=" + b64url-nopad(inPersonSecret 32)]   ONLY on the QR code, never a shared link;
 *              stored, not used for any key yet (psk_v2), NOT in the proof. A malformed or repeated
 *              `s` is dropped, never fatal; unknown keys are ignored (not even decoded).
 *   proof    = HMAC-SHA256(key = token, "PinkyPair-v1" ‖ u32be(len sid) ‖ sid ‖ u32be(32) ‖ initiatorPub
 *                                       ‖ u32be(32) ‖ responderPub), standard base64 WITH padding (44 chars)
 *   check    = "pinkypair-check:" + b64url-nopad(HKDF-SHA256(sessionKey, salt "PinkyPair-Check-v1", info "", 16))
 *
 * "initiator" / "responder" are ROLES (who made the invite / who claims it), not apps.
 * Nothing here logs; never log a fragment, a token or a proof.
 */
object KeyInLink {
    const val KEY_PROOF_LABEL = "PinkyPair-v1"
    const val CHECK_SALT = "PinkyPair-Check-v1"
    const val CHECK_PREFIX = "pinkypair-check:"
    const val PUBLIC_KEY_BYTES = 32
    const val TOKEN_BYTES = 16
    const val KEY_PROOF_BYTES = 32
    const val IN_PERSON_SECRET_BYTES = 32
    private const val MAX_FRAGMENT_LENGTH = 2048

    /**
     * What a fragment carries. [inPersonSecret]: the QR's `s` (32 bytes), null on a shared link,
     * an old inviter's QR, or when the `s` was malformed.
     */
    class Fragment(
        val initiatorPublicKey: ByteArray,
        val token: ByteArray,
        val inPersonSecret: ByteArray? = null,
    ) {
        init {
            require(inPersonSecret == null || inPersonSecret.size == IN_PERSON_SECRET_BYTES) {
                "keyInLink: in-person secret must be 32 bytes"
            }
        }

        override fun equals(other: Any?): Boolean =
            other is Fragment && initiatorPublicKey.contentEquals(other.initiatorPublicKey) &&
                token.contentEquals(other.token) &&
                (inPersonSecret?.let { s -> other.inPersonSecret?.contentEquals(s) == true } ?: (other.inPersonSecret == null))

        override fun hashCode(): Int =
            31 * (31 * initiatorPublicKey.contentHashCode() + token.contentHashCode()) + (inPersonSecret?.contentHashCode() ?: 0)

        /** Never prints the token or the secret: a stray log of this object must not leak them. */
        override fun toString(): String = "KeyInLink.Fragment(…)"

        /**
         * The canonical "#k=…&t=…" this fragment re-encodes to. NEVER carries `s`: this is what
         * shared links and every app-private record use. The QR's form is [encodeForQr].
         */
        fun encode(): String = buildFragment(initiatorPublicKey, token)

        /** The QR code's fragment: [encode] plus "&s=…" when this carries an in-person secret. */
        fun encodeForQr(): String = buildFragment(initiatorPublicKey, token, inPersonSecret)

        /** Same key and token, no in-person secret (a pasted or typed path is not in person). */
        fun withoutInPersonSecret(): Fragment = if (inPersonSecret == null) this else Fragment(initiatorPublicKey, token)
    }

    private val urlEncoder = Base64.getUrlEncoder().withoutPadding()
    private val random = SecureRandom()

    fun b64url(bytes: ByteArray): String = urlEncoder.encodeToString(bytes)

    /** A fresh random invite token (16 bytes). */
    fun newToken(): ByteArray = ByteArray(TOKEN_BYTES).also(random::nextBytes)

    /** A fresh random in-person secret (32 bytes): the QR's `s`. */
    fun newInPersonSecret(): ByteArray = ByteArray(IN_PERSON_SECRET_BYTES).also(random::nextBytes)

    /** Strict base64url without padding → exactly [len] bytes, canonical (re-encodes to [s]); null otherwise. */
    fun fromB64urlExact(s: String?, len: Int): ByteArray? {
        if (s == null) return null
        val chars = (len * 4 + 2) / 3
        if (s.length != chars || !s.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }) return null
        val out = try {
            Base64.getUrlDecoder().decode(s)
        } catch (_: IllegalArgumentException) {
            return null
        }
        return if (out.size == len && b64url(out) == s) out else null
    }

    /** Strict standard base64 WITH padding → exactly [len] bytes, canonical; null otherwise. */
    fun fromB64Exact(s: String?, len: Int): ByteArray? {
        if (s == null) return null
        val chars = 4 * ((len + 2) / 3)
        if (s.length != chars || !Regex("^[A-Za-z0-9+/]+={0,2}$").matches(s)) return null
        val out = try {
            Base64.getDecoder().decode(s)
        } catch (_: IllegalArgumentException) {
            return null
        }
        return if (out.size == len && Base64.getEncoder().encodeToString(out) == s) out else null
    }

    // ── 1. Fragment ──────────────────────────────────────────────────────

    /**
     * "#k=<K>&t=<T>": the exact string to append to the invite link. With [inPersonSecret] (ONLY
     * for the link rendered as a QR code): "#k=<K>&t=<T>&s=<S>".
     */
    fun buildFragment(initiatorPublicKey: ByteArray, token: ByteArray, inPersonSecret: ByteArray? = null): String {
        require(initiatorPublicKey.size == PUBLIC_KEY_BYTES) { "keyInLink: public key must be 32 bytes" }
        require(token.size == TOKEN_BYTES) { "keyInLink: token must be 16 bytes" }
        require(inPersonSecret == null || inPersonSecret.size == IN_PERSON_SECRET_BYTES) { "keyInLink: in-person secret must be 32 bytes" }
        val s = inPersonSecret?.let { "&s=${b64url(it)}" }.orEmpty()
        return "#k=${b64url(initiatorPublicKey)}&t=${b64url(token)}$s"
    }

    /**
     * Parse a fragment ("#k=…&t=…[&s=…]", leading "#" optional). Params split on "&", each on
     * its first "="; unknown ones ignored (never decoded); values percent-decoded once; `k` and
     * `t` exactly once each. Null when absent, repeated or malformed (the caller then pairs as an
     * old client). `s` is optional: absent, repeated or not 32 canonical bytes ⇒ dropped.
     */
    fun parseFragment(fragment: String?): Fragment? {
        if (fragment == null || fragment.length > MAX_FRAGMENT_LENGTH) return null
        val body = fragment.removePrefix("#")
        var k: String? = null
        var t: String? = null
        var s: String? = null
        var kSeen = 0
        var tSeen = 0
        var sSeen = 0
        for (part in body.split('&')) {
            val eq = part.indexOf('=')
            if (eq < 0) continue
            val name = part.substring(0, eq)
            if (name != "k" && name != "t" && name != "s") continue
            val value = percentDecode(part.substring(eq + 1))
            when (name) {
                "k" -> { k = value ?: return null; kSeen++ }
                "t" -> { t = value ?: return null; tSeen++ }
                else -> { s = value; sSeen++ } // a broken escape leaves null: dropped below
            }
        }
        if (kSeen != 1 || tSeen != 1) return null
        val pub = fromB64urlExact(k, PUBLIC_KEY_BYTES) ?: return null
        val token = fromB64urlExact(t, TOKEN_BYTES) ?: return null
        val secret = if (sSeen == 1) fromB64urlExact(s, IN_PERSON_SECRET_BYTES) else null
        return Fragment(pub, token, secret)
    }

    /** The fragment of a whole invite URL (text after the FIRST "#"), parsed; null if none or bad. */
    fun parseFragmentFromUrl(url: String?): Fragment? {
        if (url == null) return null
        val i = url.indexOf('#')
        return if (i < 0) null else parseFragment(url.substring(i + 1))
    }

    /**
     * JS `decodeURIComponent` semantics: only `%XX` sequences are decoded (a "+" stays "+",
     * unlike java.net.URLDecoder); a malformed escape or invalid UTF-8 is an error (null).
     */
    fun percentDecode(s: String): String? {
        if ('%' !in s) return s
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '%') {
                if (i + 2 >= s.length) return null
                val hi = Character.digit(s[i + 1], 16)
                val lo = Character.digit(s[i + 2], 16)
                if (hi < 0 || lo < 0) return null
                out.write(hi * 16 + lo)
                i += 3
            } else {
                out.write(c.toString().toByteArray(Charsets.UTF_8))
                i++
            }
        }
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
        return try {
            decoder.decode(ByteBuffer.wrap(out.toByteArray())).toString()
        } catch (_: java.nio.charset.CharacterCodingException) {
            null
        }
    }

    // ── 2. Key proof ─────────────────────────────────────────────────────

    /** The exact bytes the proof's HMAC covers. */
    fun keyProofMessage(sessionId: String, initiatorPublicKey: ByteArray, responderPublicKey: ByteArray): ByteArray {
        require(initiatorPublicKey.size == PUBLIC_KEY_BYTES && responderPublicKey.size == PUBLIC_KEY_BYTES) {
            "keyInLink: public keys must be 32 bytes"
        }
        val label = KEY_PROOF_LABEL.toByteArray(Charsets.UTF_8)
        val sid = sessionId.toByteArray(Charsets.UTF_8)
        return ByteBuffer.allocate(label.size + 4 + sid.size + 4 + 32 + 4 + 32)
            .put(label)
            .putInt(sid.size).put(sid) // ByteBuffer is big-endian by default
            .putInt(initiatorPublicKey.size).put(initiatorPublicKey)
            .putInt(responderPublicKey.size).put(responderPublicKey)
            .array()
    }

    fun keyProofBytes(token: ByteArray, sessionId: String, initiatorPublicKey: ByteArray, responderPublicKey: ByteArray): ByteArray {
        require(token.size == TOKEN_BYTES) { "keyInLink: token must be 16 bytes" }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(token, "HmacSHA256"))
        return mac.doFinal(keyProofMessage(sessionId, initiatorPublicKey, responderPublicKey))
    }

    /** The proof as sent with `relay:completePairingSession { keyProof }`: standard base64, padded. */
    fun keyProof(token: ByteArray, sessionId: String, initiatorPublicKey: ByteArray, responderPublicKey: ByteArray): String =
        Base64.getEncoder().encodeToString(keyProofBytes(token, sessionId, initiatorPublicKey, responderPublicKey))

    /** Initiator: does the relayed proof match the responder key the server relayed? Constant-time. */
    fun verifyKeyProof(
        proof: String?,
        token: ByteArray,
        sessionId: String,
        initiatorPublicKey: ByteArray,
        responderPublicKey: ByteArray,
    ): Boolean {
        val given = fromB64Exact(proof, KEY_PROOF_BYTES) ?: return false
        if (token.size != TOKEN_BYTES || initiatorPublicKey.size != PUBLIC_KEY_BYTES || responderPublicKey.size != PUBLIC_KEY_BYTES) return false
        return MessageDigest.isEqual(keyProofBytes(token, sessionId, initiatorPublicKey, responderPublicKey), given)
    }

    // ── 3. Check QR ──────────────────────────────────────────────────────

    /** "pinkypair-check:<22 chars>" from the stored 32-byte session key. */
    fun checkPayload(sessionKey: ByteArray): String {
        require(sessionKey.size == 32) { "keyInLink: session key must be 32 bytes" }
        val check = Hkdf.computeHkdf("HMACSHA256", sessionKey, CHECK_SALT.toByteArray(Charsets.UTF_8), ByteArray(0), 16)
        return CHECK_PREFIX + b64url(check)
    }

    /** Is this scanned text a well-formed check payload? */
    fun isCheckPayload(s: String?): Boolean =
        s != null && s.startsWith(CHECK_PREFIX) && fromB64urlExact(s.substring(CHECK_PREFIX.length), 16) != null

    /** Outcome of comparing a scanned check QR with this phone's own. */
    enum class CheckResult { MATCH, MISMATCH, NOT_A_CHECK_CODE }

    /** Scanner side: compare [scanned] (trimmed) with this phone's own value, constant-time. */
    fun compareCheck(scanned: String?, sessionKey: ByteArray): CheckResult {
        val s = scanned?.trim()
        if (!isCheckPayload(s)) return CheckResult.NOT_A_CHECK_CODE
        val own = checkPayload(sessionKey)
        return if (MessageDigest.isEqual(own.toByteArray(Charsets.UTF_8), s!!.toByteArray(Charsets.UTF_8))) {
            CheckResult.MATCH
        } else {
            CheckResult.MISMATCH
        }
    }
}
// END COPY kotlin-keyinlink
