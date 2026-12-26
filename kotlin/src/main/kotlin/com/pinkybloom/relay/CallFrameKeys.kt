// SPDX-License-Identifier: Apache-2.0
//
// From the Android apps (`CallFrameKeys.kt`; in store releases since 2026-12-21). Comments name paths in this repository.

package com.pinkybloom.relay

import com.google.crypto.tink.subtle.Hkdf
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Call frame encryption keys: the Kotlin mirror of the reference `ts/src/callFrames.ts` and of
 * Swift `CallFrameKeys`. Design: spec/FORWARD-SECRECY-DESIGN.md §11. Shared vectors:
 * vectors/call-frame-vectors.json (`CallFrameVectorTest`).
 *
 * ```
 * KS        = K ‖ s                                   (K first, the order psk_v2 uses)
 * frameKey  = HKDF-SHA256(KS, salt "PinkyCall-frame-v1", info callId ‖ "|" ‖ senderRole, 32)
 * macKey    = HKDF-SHA256(KS, salt "PinkyCall-frame-v1", info "offer-mac", 32)
 * pinTag    = HKDF-SHA256(KS, salt "PinkyCall-frame-v1", info "pin", 16)
 * frameMac  = base64(HMAC-SHA256(macKey, "calls_frame_v1|" ‖ kind ‖ "|" ‖ callId ‖ "|" ‖ role ‖ "|" ‖ base64(fingerprint)))
 * ```
 *
 * `s` is the in-person secret ONLY once both phones confirmed they hold the same one
 * (`InPersonKey.confirmedSecret`). Nothing here is logged, stored or sent; the frame key goes
 * straight into WebRTC's frame cryptor key provider.
 */
object CallFrameKeys {
    const val SALT = "PinkyCall-frame-v1"
    const val CAPABILITY = "calls_frame_v1"
    /** The value of a description's `frame` field. */
    const val MODE_V1 = "v1"
    /** AES-256-GCM: the key size the key provider is created with (bits). */
    const val CIPHER_KEY_BITS = 256
    const val CIPHER_KEY_BYTES = 32
    private val ROLES = setOf("bloom", "bond")
    private val KINDS = setOf("offer", "answer")

    /** K ‖ s, or null unless both are exactly 32 bytes. */
    internal fun ikm(sessionKey: ByteArray, secret: ByteArray): ByteArray? =
        if (sessionKey.size == 32 && secret.size == 32) sessionKey + secret else null

    /** Every call-frame key comes from psk_v2's K2 = HKDF(K ‖ s, "PinkyBond-v2-psk") ([ikm] is K ‖ s). */
    private fun hkdf(ikm: ByteArray, info: String, length: Int): ByteArray {
        val k2 = Hkdf.computeHkdf("HMACSHA256", ikm, "PinkyBond-v2-psk".toByteArray(Charsets.UTF_8), ByteArray(0), 32)
        return Hkdf.computeHkdf("HMACSHA256", k2, SALT.toByteArray(Charsets.UTF_8), info.toByteArray(Charsets.UTF_8), length)
    }

    /** Key material for frames SENT by [senderRole] in [callId]; null on bad input. */
    fun frameKey(sessionKey: ByteArray, secret: ByteArray, callId: String, senderRole: String): ByteArray? {
        val m = ikm(sessionKey, secret) ?: return null
        if (callId.isEmpty() || senderRole !in ROLES) return null
        return hkdf(m, "$callId|$senderRole", 32)
    }

    fun macKey(sessionKey: ByteArray, secret: ByteArray): ByteArray? =
        ikm(sessionKey, secret)?.let { hkdf(it, "offer-mac", 32) }

    /** Names "this pairing with this s" in the local downgrade pin ([com.pinkybloom.relay.CallFramePin]). */
    fun pinTag(sessionKey: ByteArray, secret: ByteArray): ByteArray? =
        ikm(sessionKey, secret)?.let { hkdf(it, "pin", 16) }

    internal fun macMessage(kind: String, callId: String, senderRole: String, fingerprint: String): ByteArray =
        "$CAPABILITY|$kind|$callId|$senderRole|${Base64.getEncoder().encodeToString(fingerprint.toByteArray(Charsets.UTF_8))}"
            .toByteArray(Charsets.UTF_8)

    private fun hmac(key: ByteArray, msg: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(msg)

    /** The `frameMac` a sender attaches to its offer or answer; null on bad input. */
    fun frameMac(
        sessionKey: ByteArray, secret: ByteArray, kind: String, callId: String, senderRole: String, fingerprint: String,
    ): String? {
        val key = macKey(sessionKey, secret) ?: return null
        if (kind !in KINDS || callId.isEmpty() || senderRole !in ROLES || fingerprint.isEmpty()) return null
        return Base64.getEncoder().encodeToString(hmac(key, macMessage(kind, callId, senderRole, fingerprint)))
    }

    /** Receiver side: canonical padded base64 of exactly 32 bytes, constant-time, and never our own role. */
    fun verifyFrameMac(
        mac: String?, sessionKey: ByteArray, secret: ByteArray, kind: String, callId: String,
        senderRole: String, ownRole: String, fingerprint: String,
    ): Boolean {
        if (mac == null || senderRole == ownRole) return false
        val got = try { Base64.getDecoder().decode(mac) } catch (_: IllegalArgumentException) { return false }
        if (got.size != 32 || Base64.getEncoder().encodeToString(got) != mac) return false
        val want = frameMac(sessionKey, secret, kind, callId, senderRole, fingerprint) ?: return false
        return MessageDigest.isEqual(Base64.getDecoder().decode(want), got)
    }

    /**
     * What webrtc-sdk's FrameCryptor derives from [frameKey] (key provider in HKDF mode, key size
     * 256, ratchet salt = [SALT], info = its fixed 128 zero bytes): the AES-256-GCM key. Only for
     * the vectors and for anyone checking a captured frame; the app never computes it itself.
     */
    fun cipherKey(frameKey: ByteArray): ByteArray =
        Hkdf.computeHkdf("HMACSHA256", frameKey, SALT.toByteArray(Charsets.UTF_8), ByteArray(128), CIPHER_KEY_BYTES)
}

/**
 * Whether a call's media frames are encrypted with the in-person key, decided by the first
 * offer/answer exchange and never changed after it. Mirror of the reference `negotiate`
 * (ts/src/callFrames.ts) and of Swift `CallFrameNegotiation`; the shared vectors'
 * `negotiation` table runs on all three. Not thread-safe: the session owns it under its lock.
 */
class CallFrameNegotiation(hasSecret: Boolean, pinned: Boolean) {
    enum class Mode(val wire: String) { UNDECIDED("undecided"), FRAME("frame"), PLAIN("plain") }

    enum class Refusal(val wire: String) {
        /** The partner's frame MAC did not verify: a different in-person secret, or forged. */
        MISMATCH("mismatch"),
        /** No frames from a partner this pairing already had a frame-encrypted call with, or after this call settled on frames. */
        DOWNGRADE("downgrade"),
        /** Frames confirmed when we never asked: they would encrypt and we could not decrypt. */
        UNEXPECTED("unexpected"),
    }

    sealed class Outcome {
        data class Accept(val mode: Mode) : Outcome()
        data class Refuse(val refusal: Refusal) : Outcome()
    }

    /** A confirmed in-person secret exists for this pairing. */
    val hasSecret: Boolean = hasSecret
    /** This pairing, with this secret, already completed a frame-verified call. */
    val pinned: Boolean = pinned && hasSecret
    var mode: Mode = Mode.UNDECIDED
        private set
    /** Our last offer carried the frame field. */
    var offered: Boolean = false
        private set

    /** Whether the description we are about to send carries the frame field; records an offer's. */
    fun outgoing(kind: CallSignal.Kind): Boolean =
        if (kind == CallSignal.Kind.OFFER) {
            offerCarriesFrame(mode, hasSecret).also { offered = it }
        } else {
            answerCarriesFrame(mode)
        }

    /** Apply an incoming offer/answer. A refusal leaves the mode as it was (the call is ending). */
    fun incoming(kind: CallSignal.Kind, frame: String?, macValid: Boolean): Outcome =
        decide(hasSecret, pinned, mode, kind, offered, frame, macValid).also {
            if (it is Outcome.Accept) mode = it.mode
        }

    companion object {
        fun decide(
            hasSecret: Boolean, pinned: Boolean, mode: Mode, incoming: CallSignal.Kind,
            offered: Boolean, frame: String?, macValid: Boolean,
        ): Outcome {
            val present = frame == CallFrameKeys.MODE_V1
            val pin = pinned && hasSecret
            if (pin && mode == Mode.PLAIN) return Outcome.Refuse(Refusal.DOWNGRADE)
            if (incoming == CallSignal.Kind.OFFER) {
                if (mode == Mode.PLAIN) return Outcome.Accept(Mode.PLAIN)
                if (present) {
                    if (!hasSecret) {
                        return if (mode == Mode.FRAME) Outcome.Refuse(Refusal.MISMATCH) else Outcome.Accept(Mode.PLAIN)
                    }
                    return if (macValid) Outcome.Accept(Mode.FRAME) else Outcome.Refuse(Refusal.MISMATCH)
                }
                return if (pin || mode == Mode.FRAME) Outcome.Refuse(Refusal.DOWNGRADE) else Outcome.Accept(Mode.PLAIN)
            }
            if (offered) {
                if (present) {
                    return if (macValid && hasSecret) Outcome.Accept(Mode.FRAME) else Outcome.Refuse(Refusal.MISMATCH)
                }
                return if (pin || mode == Mode.FRAME) Outcome.Refuse(Refusal.DOWNGRADE) else Outcome.Accept(Mode.PLAIN)
            }
            return if (present) Outcome.Refuse(Refusal.UNEXPECTED) else Outcome.Accept(Mode.PLAIN)
        }

        fun offerCarriesFrame(mode: Mode, hasSecret: Boolean): Boolean =
            mode == Mode.FRAME || (mode == Mode.UNDECIDED && hasSecret)

        fun answerCarriesFrame(mode: Mode): Boolean = mode == Mode.FRAME
    }
}
