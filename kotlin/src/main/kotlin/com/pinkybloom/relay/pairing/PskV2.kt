// SPDX-License-Identifier: Apache-2.0
//
// From the Android apps (`PskV2.kt`; in store releases since 2026-12-21). Comments name paths in this repository.

package com.pinkybloom.relay.pairing

import com.google.crypto.tink.subtle.Hkdf
import org.json.JSONException
import org.json.JSONObject
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * psk_v2: the in-person secret `s` mixed into the message key (spec/PSK-V2-SPEC.md).
 *
 * Mirrors the TS reference `ts/src/pskV2.ts` function for function, and is checked against the
 * shared vectors `vectors/psk-v2-vectors.json` (PskV2VectorTest, PskV2ScenarioTest), as are TS
 * and Swift.
 *
 *   K2  = HKDF-SHA256(K ‖ s, salt "PinkyBond-v2-psk", info "", 32)      message key
 *   CK  = HKDF-SHA256(K2,    salt "PinkyBond-v2-confirm", info "", 32)  confirmation key
 *   aad = lp("PinkyBond-v2") ‖ lp(type) ‖ lp(senderRole) ‖ lp(pairingId)
 *   wire = "v2." + base64(nonce ‖ AES-256-GCM(K2, nonce, pad(plain), aad) ‖ tag)
 *
 * K2 replaces K ONLY as the AES-GCM key of relay messages (and legacy v1 media blobs). Relay auth,
 * the 6-digit code, the check QR value and the call fingerprint key keep deriving from K, and the
 * stored K is never replaced. `s` is never logged and never leaves this phone.
 */
object PskV2 {
    const val PSK_SALT = "PinkyBond-v2-psk"
    const val CONFIRM_SALT = "PinkyBond-v2-confirm"
    const val CONFIRM_LABEL = "PinkyBond-v2-confirm"
    const val AAD_LABEL = "PinkyBond-v2"
    const val WIRE_PREFIX = "v2."
    const val CAPABILITY = "psk_v2"
    const val CONFIRM_KIND = "psk_confirm"
    const val PAD_MIN = 256
    const val PAD_STEP = 16384
    const val NONCE_BYTES = 12
    const val TAG_BYTES = 16
    const val SECRET_BYTES = 32

    /** A secret this phone SHOWED in a check QR is good for this long unless the partner confirms it. */
    const val SHOWN_TTL_MILLIS: Long = 10 * 60 * 1000L

    private val random = SecureRandom()
    private val B64_BODY = Regex("^[A-Za-z0-9+/]*={0,2}$")

    // ── 1. Keys ──────────────────────────────────────────────────────────

    fun messageKey(sessionKey: ByteArray, secret: ByteArray): ByteArray {
        require(sessionKey.size == 32 && secret.size == SECRET_BYTES) { "pskV2: K and s must be 32 bytes" }
        return Hkdf.computeHkdf("HMACSHA256", sessionKey + secret, PSK_SALT.toByteArray(Charsets.UTF_8), ByteArray(0), 32)
    }

    fun confirmKey(k2: ByteArray): ByteArray =
        Hkdf.computeHkdf("HMACSHA256", k2, CONFIRM_SALT.toByteArray(Charsets.UTF_8), ByteArray(0), 32)

    fun newSecret(): ByteArray = ByteArray(SECRET_BYTES).also(random::nextBytes)

    // ── 2. Envelope ──────────────────────────────────────────────────────

    fun lp(s: String): ByteArray {
        val b = s.toByteArray(Charsets.UTF_8)
        return ByteBuffer.allocate(4).putInt(b.size).array() + b
    }

    fun aad(messageType: String, senderRole: String, pairingId: String): ByteArray =
        lp(AAD_LABEL) + lp(messageType) + lp(senderRole) + lp(pairingId)

    fun bucket(n: Int): Int {
        if (n <= PAD_STEP) {
            var b = PAD_MIN
            while (b < n) b *= 2
            return b
        }
        return ((n + PAD_STEP - 1) / PAD_STEP) * PAD_STEP
    }

    fun pad(plain: ByteArray): ByteArray {
        val out = ByteArray(bucket(plain.size + 1))
        System.arraycopy(plain, 0, out, 0, plain.size)
        out[plain.size] = 0x80.toByte()
        return out
    }

    fun unpad(padded: ByteArray): ByteArray? {
        var i = padded.size - 1
        while (i >= 0 && padded[i] == 0.toByte()) i--
        if (i < 0 || padded[i] != 0x80.toByte()) return null
        return padded.copyOfRange(0, i)
    }

    fun isV2(wire: String?): Boolean = wire != null && wire.startsWith(WIRE_PREFIX)

    fun seal(k2: ByteArray, messageType: String, senderRole: String, pairingId: String, plaintext: ByteArray): String =
        sealPadded(k2, messageType, senderRole, pairingId, pad(plaintext), ByteArray(NONCE_BYTES).also(random::nextBytes))

    /** Deterministic nonce: vectors only. */
    internal fun sealWithNonce(k2: ByteArray, messageType: String, senderRole: String, pairingId: String, plaintext: ByteArray, nonce: ByteArray): String =
        sealPadded(k2, messageType, senderRole, pairingId, pad(plaintext), nonce)

    internal fun sealPadded(k2: ByteArray, messageType: String, senderRole: String, pairingId: String, padded: ByteArray, nonce: ByteArray): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k2, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
        cipher.updateAAD(aad(messageType, senderRole, pairingId))
        return WIRE_PREFIX + Base64.getEncoder().encodeToString(nonce + cipher.doFinal(padded))
    }

    /** Plaintext, or null on ANY failure. [senderRole] is the role the receiver expects: its partner's. */
    fun open(k2: ByteArray, messageType: String, senderRole: String, pairingId: String, wire: String?): ByteArray? {
        if (!isV2(wire)) return null
        val body = wire!!.substring(WIRE_PREFIX.length)
        if (!B64_BODY.matches(body) || body.length % 4 != 0) return null
        val raw = try {
            Base64.getDecoder().decode(body)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (raw.size < NONCE_BYTES + PAD_MIN + TAG_BYTES) return null
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(k2, "AES"), GCMParameterSpec(TAG_BYTES * 8, raw, 0, NONCE_BYTES))
            cipher.updateAAD(aad(messageType, senderRole, pairingId))
            unpad(cipher.doFinal(raw, NONCE_BYTES, raw.size - NONCE_BYTES))
        } catch (_: GeneralSecurityException) {
            null
        }
    }

    // ── 3. Confirmation ──────────────────────────────────────────────────

    fun confirmMessage(pairingId: String, senderRole: String): ByteArray =
        lp(CONFIRM_LABEL) + lp(pairingId) + lp(senderRole)

    fun confirmMac(sessionKey: ByteArray, secret: ByteArray, pairingId: String, senderRole: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(confirmKey(messageKey(sessionKey, secret)), "HmacSHA256"))
        return Base64.getEncoder().encodeToString(mac.doFinal(confirmMessage(pairingId, senderRole)))
    }

    fun verifyConfirmMac(mac: String?, sessionKey: ByteArray, secret: ByteArray, pairingId: String, senderRole: String): Boolean {
        if (mac == null) return false
        val want = confirmMac(sessionKey, secret, pairingId, senderRole)
        return MessageDigest.isEqual(want.toByteArray(Charsets.UTF_8), mac.toByteArray(Charsets.UTF_8))
    }

    // ── 4. Check QR with s ───────────────────────────────────────────────

    fun checkPayloadWithSecret(sessionKey: ByteArray, secret: ByteArray): String =
        KeyInLink.checkPayload(sessionKey) + "&s=" + KeyInLink.b64url(secret)

    sealed class CheckScan {
        /** The check matched; [secret] is the QR's `s` when it carried exactly one well-formed one. */
        class Match(val secret: ByteArray?) : CheckScan() {
            override fun toString(): String = "CheckScan.Match(secret=${secret != null})"
        }
        object Mismatch : CheckScan()
        object NotACheckCode : CheckScan()
    }

    /** Scanner side. `s` is returned only with a matching check; a malformed `s` is dropped, never fatal. */
    fun parseCheckScan(scanned: String?, sessionKey: ByteArray): CheckScan {
        val text = scanned?.trim() ?: return CheckScan.NotACheckCode
        if (!text.startsWith(KeyInLink.CHECK_PREFIX)) return CheckScan.NotACheckCode
        val amp = text.indexOf('&')
        val checkPart = if (amp < 0) text else text.substring(0, amp)
        if (KeyInLink.fromB64urlExact(checkPart.substring(KeyInLink.CHECK_PREFIX.length), 16) == null) return CheckScan.NotACheckCode
        val own = KeyInLink.checkPayload(sessionKey)
        if (!MessageDigest.isEqual(own.toByteArray(Charsets.UTF_8), checkPart.toByteArray(Charsets.UTF_8))) return CheckScan.Mismatch
        var secret: ByteArray? = null
        var count = 0
        if (amp >= 0) {
            for (param in text.substring(amp + 1).split('&')) {
                if (!param.startsWith("s=")) continue
                count++
                secret = KeyInLink.fromB64urlExact(param.substring(2), SECRET_BYTES)
            }
        }
        return CheckScan.Match(if (count == 1) secret else null)
    }

    // ── 5. State machine ─────────────────────────────────────────────────

    enum class Origin(val wire: String) {
        PAIRING("pairing"), SHOWN("shown"), SCANNED("scanned");

        companion object {
            fun fromWire(s: String?): Origin? = entries.firstOrNull { it.wire == s }
        }
    }

    enum class Slot { ACTIVE, CANDIDATE, PREVIOUS }

    /** [hello]: this phone's confirmation is handed to the relay. [ok]: the partner proved it holds it. `s` is hex. */
    data class Secret(val s: String, val origin: Origin, val at: Long, val hello: Boolean = false, val ok: Boolean = false) {
        override fun toString(): String = "Secret(origin=${origin.wire}, hello=$hello, ok=$ok)"
    }

    /** One per pairing, persisted beside K, never in a backup. [send] and [lock] only ever go false → true. */
    data class Record(
        val pairingId: String,
        val active: Secret? = null,
        val candidate: Secret? = null,
        /** The active secret before the last rotation (hex): still OPENS the partner's messages, never seals. */
        val previous: String? = null,
        /** This phone seals partner content under K2(active) only, never K again. */
        val send: Boolean = false,
        /** This phone refuses K-only content from the partner (it has seen the partner seal under K2). */
        val lock: Boolean = false,
        /** The partner seals under a key this phone lacks (a restored phone): scan again together. */
        val rescan: Boolean = false,
        /** This phone refused K-only content from the partner (the partner lost its key): scan again. */
        val partnerStale: Boolean = false,
        /** The last confirmation from the partner matched none of this phone's secrets. */
        val mismatch: Boolean = false,
    ) {
        override fun toString(): String =
            "PskV2.Record(active=${active != null}, candidate=${candidate != null}, send=$send, lock=$lock, rescan=$rescan, partnerStale=$partnerStale, mismatch=$mismatch)"

        fun toJson(): String = JSONObject()
            .put("v", 1)
            .put("pairingId", pairingId)
            .apply { active?.let { put("active", it.json()) } }
            .apply { candidate?.let { put("candidate", it.json()) } }
            .apply { previous?.let { put("previous", it) } }
            .put("send", send).put("lock", lock).put("rescan", rescan)
            .put("partnerStale", partnerStale).put("mismatch", mismatch)
            .toString()

        companion object {
            private fun Secret.json() = JSONObject().put("s", s).put("origin", origin.wire).put("at", at).put("hello", hello).put("ok", ok)
            private fun secret(o: JSONObject?): Secret? {
                o ?: return null
                val s = o.optString("s").takeIf { it.length == SECRET_BYTES * 2 } ?: return null
                val origin = Origin.fromWire(o.optString("origin")) ?: return null
                return Secret(s, origin, o.optLong("at"), o.optBoolean("hello"), o.optBoolean("ok"))
            }

            fun fromJson(json: String): Record? = try {
                val o = JSONObject(json)
                Record(
                    pairingId = o.getString("pairingId"),
                    active = secret(o.optJSONObject("active")),
                    candidate = secret(o.optJSONObject("candidate")),
                    previous = o.optString("previous").takeIf { it.length == SECRET_BYTES * 2 },
                    send = o.optBoolean("send"),
                    lock = o.optBoolean("lock"),
                    rescan = o.optBoolean("rescan"),
                    partnerStale = o.optBoolean("partnerStale"),
                    mismatch = o.optBoolean("mismatch"),
                )
            } catch (_: JSONException) {
                null
            }
        }
    }

    fun emptyRecord(pairingId: String) = Record(pairingId)

    /** A restored phone whose backup said the pairing was on the in-person key (the flag, never the key). */
    fun restoredRecord(pairingId: String) = Record(pairingId, send = true, lock = true, rescan = true)

    private fun shownExpired(x: Secret?, now: Long) = x != null && x.origin == Origin.SHOWN && !x.hello && now - x.at > SHOWN_TTL_MILLIS

    /** A new secret: from pairing, from scanning the partner's check QR, or minted to show in ours. */
    fun storeSecret(rec: Record, s: String, origin: Origin, now: Long): Record {
        if (rec.active?.s == s || rec.candidate?.s == s) return rec
        val fresh = Secret(s, origin, now)
        if (!rec.send || rec.active == null) return rec.copy(active = fresh, candidate = null)
        return rec.copy(candidate = fresh)
    }

    /**
     * The secret this phone's check QR carries now: reuse, or mint ([minted]) when none is usable. A pairing secret
     * the partner has not proven is never reused: it rode the pairing QR, which a camera app may have opened in a
     * browser (§7.1, the partner's phone then dropped it), so the check QR carries one only ever on this screen.
     */
    fun qrSecret(rec: Record, now: Long, minted: String): Pair<Record, String> {
        val candidateSlot = rec.send && rec.active != null
        val current = if (candidateSlot) rec.candidate else rec.active
        if (current != null && !shownExpired(current, now) && (current.origin != Origin.PAIRING || current.ok)) return rec to current.s
        val cleared = if (candidateSlot) rec.copy(candidate = null) else rec.copy(active = null)
        return storeSecret(cleared, minted, Origin.SHOWN, now) to minted
    }

    /** A screenshot or screen capture while the check QR was up: forget the QR slot's secret. */
    fun forgetShown(rec: Record): Record =
        if (rec.send && rec.active != null) rec.copy(candidate = null) else rec.copy(active = null)

    sealed class SealChoice {
        object V1 : SealChoice() { override fun toString() = "v1" }
        object Refuse : SealChoice() { override fun toString() = "refuse" }
        data class V2(val s: String) : SealChoice() { override fun toString() = "v2" }
    }

    /** Partner content: K2(active) once sending under K2 (only a proven secret), never K again; K before. */
    fun sealContent(rec: Record): SealChoice {
        if (!rec.send) return SealChoice.V1
        val a = rec.active
        return if (a != null && a.ok) SealChoice.V2(a.s) else SealChoice.Refuse
    }

    /** A psk_confirm for [s]: under K2(s) once sending under K2, else K (it carries only a MAC). */
    fun sealConfirm(rec: Record, s: String): SealChoice = if (rec.send) SealChoice.V2(s) else SealChoice.V1

    fun openOrder(rec: Record): List<Pair<Slot, String>> = buildList {
        rec.active?.let { add(Slot.ACTIVE to it.s) }
        rec.candidate?.let { add(Slot.CANDIDATE to it.s) }
        rec.previous?.let { add(Slot.PREVIOUS to it) }
    }

    /** Per received row, decided against the record as it was when the batch began. */
    sealed class Received {
        data class V2(val opened: Slot?) : Received()
        /** [refused]: it opened under K, but this phone is locked and it was not a psk_confirm. */
        data class V1(val refused: Boolean) : Received()
    }

    fun acceptsV1(rec: Record, isConfirm: Boolean): Boolean = !rec.lock || isConfirm

    private fun promote(rec: Record): Record {
        val c = rec.candidate ?: return rec
        return rec.copy(previous = rec.active?.s ?: rec.previous, active = c, candidate = null)
    }

    private fun proven(rec: Record): Record = rec.active?.let { rec.copy(active = it.copy(ok = true)) } ?: rec

    /** Applied after a whole batch, so a K-only row the partner sent just before switching still counts. */
    fun afterRow(rec: Record, row: Received): Record = when (row) {
        is Received.V1 -> if (row.refused) rec.copy(partnerStale = true) else rec
        is Received.V2 -> when (row.opened) {
            null -> rec.copy(rescan = true)
            Slot.PREVIOUS -> rec.copy(lock = true)
            Slot.CANDIDATE -> proven(promote(rec)).copy(send = true, lock = true, rescan = false, partnerStale = false)
            Slot.ACTIVE -> proven(rec).copy(send = true, lock = true, rescan = false, partnerStale = false)
        }
    }

    /**
     * The partner's psk_confirm. [verify] checks its MAC for a secret (hex) with the PARTNER's role.
     * Returns the updated record and the secret this phone now owes its own confirmation for, or null.
     */
    fun onConfirm(rec: Record, now: Long, verify: (String) -> Boolean): Pair<Record, String?> {
        for (slot in listOf(Slot.ACTIVE, Slot.CANDIDATE)) {
            val x = (if (slot == Slot.ACTIVE) rec.active else rec.candidate) ?: continue
            if (shownExpired(x, now) || !verify(x.s)) continue
            val next = proven(if (slot == Slot.CANDIDATE) promote(rec) else rec)
                .copy(send = true, rescan = false, mismatch = false)
            val a = next.active
            return next to (if (a != null && !a.hello) a.s else null)
        }
        return rec.copy(mismatch = true) to null
    }

    /** Secrets this phone should send its confirmation for now, unasked. */
    fun confirmsDue(rec: Record, partnerAdvertises: Boolean): List<String> = buildList {
        for ((isActive, x) in listOf(true to rec.active, false to rec.candidate)) {
            if (x == null || x.hello) continue
            if (x.origin == Origin.SCANNED || (x.origin == Origin.PAIRING && partnerAdvertises) || (isActive && rec.send)) add(x.s)
        }
    }

    fun markConfirmSent(rec: Record, s: String): Record {
        fun mark(x: Secret?) = if (x != null && x.s == s) x.copy(hello = true) else x
        return rec.copy(active = mark(rec.active), candidate = mark(rec.candidate))
    }

    enum class Status(val wire: String) { OFF("off"), WAITING("waiting"), ON("on"), SCAN_AGAIN("scanAgain") }

    /** What Settings shows. ON = both phones seal under K2 and this one refuses K. */
    fun status(rec: Record?): Status {
        rec ?: return Status.OFF
        if (rec.rescan || rec.partnerStale || (rec.send && rec.active?.ok != true)) return Status.SCAN_AGAIN
        if (rec.lock && rec.active != null) return Status.ON
        if (rec.active != null || rec.send) return Status.WAITING
        return Status.OFF
    }

    // ── 6. One received row ──────────────────────────────────────────────

    sealed class RowOutcome {
        abstract val row: Received?
        class Accept(val plaintext: ByteArray, override val row: Received) : RowOutcome()
        class Refuse(override val row: Received) : RowOutcome()
        class Drop(override val row: Received?) : RowOutcome()
    }

    /**
     * Classify one received row against the record AS IT WAS WHEN THE BATCH BEGAN. [openV1] is the
     * K-only open; [isConfirm] says whether a K-only plaintext is a psk_confirm app event. The caller
     * applies [afterRow] for every collected row once the batch is done.
     */
    fun openRow(
        rec: Record,
        sessionKey: ByteArray,
        wire: String,
        messageType: String,
        partnerRole: String,
        openV1: (String) -> ByteArray?,
        isConfirm: (String, ByteArray) -> Boolean,
    ): RowOutcome {
        if (isV2(wire)) {
            for ((slot, s) in openOrder(rec)) {
                val plain = open(messageKey(sessionKey, hex(s)), messageType, partnerRole, rec.pairingId, wire)
                if (plain != null) return RowOutcome.Accept(plain, Received.V2(slot))
            }
            return RowOutcome.Drop(Received.V2(null))
        }
        val plain = openV1(wire) ?: return RowOutcome.Drop(null)
        return if (acceptsV1(rec, isConfirm(messageType, plain))) RowOutcome.Accept(plain, Received.V1(false))
        else RowOutcome.Refuse(Received.V1(true))
    }

    /** Is a K-only plaintext of [messageType] a psk_confirm app event? */
    fun isConfirmPlaintext(messageType: String, plain: ByteArray): Boolean {
        if (messageType != "app_event") return false
        return try {
            JSONObject(String(plain, Charsets.UTF_8)).optString("kind") == CONFIRM_KIND
        } catch (_: JSONException) {
            false
        }
    }

    // ── 7. Legacy v1 media blobs (spec §3) ──────────────────────────────

    /** Old box format, no prefix/AAD/padding: the v2 keys first, then K only while not locked. */
    fun openLegacyBlob(rec: Record, sessionKey: ByteArray, sealed: ByteArray): ByteArray? {
        for ((_, s) in openOrder(rec)) {
            com.pinkybloom.relay.PinkyCrypto.decrypt(sealed, messageKey(sessionKey, hex(s)))?.let { return it }
        }
        return if (!rec.lock) com.pinkybloom.relay.PinkyCrypto.decrypt(sealed, sessionKey) else null
    }

    // ── hex ──

    fun hex(s: String): ByteArray = ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
}
