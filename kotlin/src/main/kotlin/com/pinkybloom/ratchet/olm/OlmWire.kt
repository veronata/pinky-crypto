// SPDX-License-Identifier: Apache-2.0
//
// From the Android apps (`OlmWire.kt`; in store releases since 2026-12-21).

package com.pinkybloom.ratchet.olm

import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

/**
 * Byte-level formats of olm_v1 (spec/OLM-V1-SPEC.md). Must match swift
 * `OlmWire.swift` byte for byte; vectors/olm-v1-vectors.json pins both.
 */
object OlmWire {
    /** Capability token both phones advertise (push:registerDeviceToken). */
    const val CAPABILITY = "olm_v1"

    /** Relay types whose content goes through Olm (design §5). Everything else stays outer-only. */
    val OLM_TYPES: Set<String> = setOf("chat", "media_chat", "app_event", "app_event_ephemeral", "snapshot")

    const val KEYS_KIND = "olm_keys"
    const val START_KIND = "olm_start"

    /**
     * App-event kinds that may travel outer-only after the pair moved to Olm (see Swift): the layer's
     * own announcement, psk_v2's confirmation, and call frame encryption's `call_frames` statement
     * (no content; it must open under K2 itself so the receiver can pin the pair).
     */
    val DEFAULT_OUTER_ONLY_KINDS: Set<String> = setOf(KEYS_KIND, "psk_confirm", "call_frames")

    /** NUL "olm1." */
    internal val MAGIC = byteArrayOf(0x00, 0x6F, 0x6C, 0x6D, 0x31, 0x2E)

    internal const val KEYS_LABEL = "PinkyBond-olm-keys-v1"

    // lp

    fun lp(s: String): ByteArray = lp(s.toByteArray(Charsets.UTF_8))

    fun lp(d: ByteArray): ByteArray {
        val n = d.size
        return byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte()) + d
    }

    // Identity binding

    fun bindingKey(tier: OlmTier, pairingKey: ByteArray): ByteArray {
        val salt = if (tier == OlmTier.K2) "PinkyBond-v2-olm-identity" else "PinkyBond-v1-olm-identity"
        return hkdf(pairingKey, salt.toByteArray(Charsets.UTF_8), ByteArray(0), 32)
    }

    fun hmac(key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(message)
    }

    /** RFC 5869 HKDF-SHA256 (an empty salt means 32 zero bytes, as in CryptoKit). */
    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val prk = hmac(if (salt.isEmpty()) ByteArray(32) else salt, ikm)
        val out = java.io.ByteArrayOutputStream()
        var t = ByteArray(0)
        var i = 1
        while (out.size() < length) {
            t = hmac(prk, t + info + byteArrayOf(i.toByte()))
            out.write(t)
            i++
        }
        return out.toByteArray().copyOf(length)
    }

    fun constantTimeEqual(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    // Base64

    fun b64(d: ByteArray): String = Base64.getEncoder().encodeToString(d)

    /** Standard padded base64, and only that. */
    fun canonicalBase64(s: String): ByteArray? = try {
        val d = Base64.getDecoder().decode(s)
        if (b64(d) == s) d else null
    } catch (_: IllegalArgumentException) {
        null
    }

    // Frame

    class Frame(val messageType: Int, val sessionId: String, val body: ByteArray) {
        override fun equals(other: Any?): Boolean = other is Frame && other.messageType == messageType &&
            other.sessionId == sessionId && other.body.contentEquals(body)
        override fun hashCode(): Int = sessionId.hashCode() * 31 + messageType
    }

    fun encodeFrame(f: Frame): ByteArray =
        MAGIC + "${f.messageType}.${f.sessionId}.${b64(f.body)}".toByteArray(Charsets.UTF_8)

    fun isFrame(d: ByteArray): Boolean =
        d.size >= MAGIC.size && d.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)

    fun decodeFrame(d: ByteArray): Frame? {
        if (!isFrame(d)) return null
        val rest = strictUtf8(d.copyOfRange(MAGIC.size, d.size)) ?: return null
        val parts = rest.split(".")
        if (parts.size != 3) return null
        if (parts[0] != "0" && parts[0] != "1") return null
        if (parts[1].isEmpty() || parts[1].length > 64) return null
        val body = canonicalBase64(parts[2]) ?: return null
        if (body.isEmpty()) return null
        return Frame(if (parts[0] == "0") 0 else 1, parts[1], body)
    }

    // Inner plaintext

    fun inner(type: String, payload: ByteArray): ByteArray = lp(type) + payload

    fun splitInner(d: ByteArray): Pair<String, ByteArray>? {
        if (d.size < 4) return null
        val n = (d[0].toInt() and 0xFF shl 24) or (d[1].toInt() and 0xFF shl 16) or
            (d[2].toInt() and 0xFF shl 8) or (d[3].toInt() and 0xFF)
        if (n < 0 || n > 64 || d.size < 4 + n) return null
        val t = strictUtf8(d.copyOfRange(4, 4 + n)) ?: return null
        return t to d.copyOfRange(4 + n, d.size)
    }

    internal fun strictUtf8(d: ByteArray): String? = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
            .decode(java.nio.ByteBuffer.wrap(d)).toString()
    } catch (_: java.nio.charset.CharacterCodingException) {
        null
    }

    // App events

    /** Kind and extra of an app_event plaintext (AppEvent JSON), or null. */
    fun appEventKind(plaintext: ByteArray): Pair<String, Map<String, String>>? {
        val text = strictUtf8(plaintext) ?: return null
        val obj = try { JSONObject(text) } catch (_: Exception) { return null }
        val kind = obj.opt("kind") as? String ?: return null
        val extra = mutableMapOf<String, String>()
        obj.optJSONObject("extra")?.let { e ->
            for (k in e.keys()) (e.opt(k) as? String)?.let { extra[k] = it }
        }
        return kind to extra
    }

    /** AppEvent JSON with the same keys as the apps' AppEvent. */
    fun appEventJson(kind: String, extra: Map<String, String>, eventId: String = UUID.randomUUID().toString(),
                     timestamp: Double = System.currentTimeMillis() / 1000.0): ByteArray {
        val o = JSONObject()
        o.put("eventID", eventId)
        o.put("kind", kind)
        o.put("extra", JSONObject(extra))
        o.put("timestamp", timestamp)
        return o.toString().toByteArray(Charsets.UTF_8)
    }
}

/** Which pairing key binds the identity: K, or K2 once the pair is on the in-person key. */
enum class OlmTier(val wire: String) {
    K("k"),
    K2("k2");

    companion object {
        fun of(s: String?): OlmTier? = entries.firstOrNull { it.wire == s }
    }
}

/** The `olm_keys` announcement. */
class OlmKeys(
    val gen: Long,
    val ik: ByteArray,
    val sk: ByteArray,
    val fk: ByteArray,
    val tier: OlmTier,
    val reply: Boolean,
    val reset: Boolean,
    val mac: String,
) {
    fun macInput(pairingId: String, senderRole: String): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(OlmWire.lp(OlmWire.KEYS_LABEL))
        for (s in listOf(pairingId, senderRole, tier.wire, gen.toString(), OlmWire.b64(ik), OlmWire.b64(sk),
            OlmWire.b64(fk), if (reply) "1" else "0", if (reset) "1" else "0")) {
            out.write(OlmWire.lp(s))
        }
        return out.toByteArray()
    }

    fun verifies(pairingId: String, senderRole: String, pairingKey: ByteArray): Boolean {
        val given = OlmWire.canonicalBase64(mac) ?: return false
        val expected = OlmWire.hmac(OlmWire.bindingKey(tier, pairingKey), macInput(pairingId, senderRole))
        return OlmWire.constantTimeEqual(given, expected)
    }

    val extra: Map<String, String>
        get() = mapOf(
            "v" to "1", "gen" to gen.toString(), "ik" to OlmWire.b64(ik), "sk" to OlmWire.b64(sk),
            "fk" to OlmWire.b64(fk), "tier" to tier.wire, "reply" to if (reply) "1" else "0",
            "reset" to if (reset) "1" else "0", "mac" to mac,
        )

    companion object {
        fun signed(gen: Long, ik: ByteArray, sk: ByteArray, fk: ByteArray, tier: OlmTier, reply: Boolean,
                   reset: Boolean, pairingId: String, senderRole: String, pairingKey: ByteArray): OlmKeys {
            val unsigned = OlmKeys(gen, ik, sk, fk, tier, reply, reset, "")
            val mac = OlmWire.hmac(OlmWire.bindingKey(tier, pairingKey), unsigned.macInput(pairingId, senderRole))
            return OlmKeys(gen, ik, sk, fk, tier, reply, reset, OlmWire.b64(mac))
        }

        /** Strict parse, same rules as Swift. */
        fun parse(e: Map<String, String>): OlmKeys? {
            if (e["v"] != "1") return null
            val genS = e["gen"] ?: return null
            val gen = genS.toLongOrNull() ?: return null
            if (gen <= 0 || gen.toString() != genS) return null
            val ik = e["ik"]?.let(OlmWire::canonicalBase64)?.takeIf { it.size == 32 } ?: return null
            val sk = e["sk"]?.let(OlmWire::canonicalBase64)?.takeIf { it.size == 32 } ?: return null
            val fk = e["fk"]?.let(OlmWire::canonicalBase64)?.takeIf { it.size == 32 } ?: return null
            val tier = OlmTier.of(e["tier"]) ?: return null
            val reply = e["reply"]?.takeIf { it == "0" || it == "1" } ?: return null
            val reset = e["reset"]?.takeIf { it == "0" || it == "1" } ?: return null
            val mac = e["mac"] ?: return null
            return OlmKeys(gen, ik, sk, fk, tier, reply == "1", reset == "1", mac)
        }
    }
}
