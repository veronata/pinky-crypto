// SPDX-License-Identifier: Apache-2.0
//
// From the Android apps (`OlmStore.kt`; in the store releases since PinkyBloom 1.38.0 / PinkyBond 1.33.0). Edits: the calls into the
// Android Keystore (`AndroidAesKeyStore`) and `FileOlmStore.forApp` are in kotlin/android/, so the cipher has no
// default key store here.

package com.pinkybloom.ratchet.olm

import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONArray
import org.json.JSONObject

/**
 * The per-pairing olm_v1 state (OLM-V1-SPEC §5). JSON keys match the Swift `OlmRecord` so records
 * travel in the shared transcripts; every non-optional key is always written (Swift requires them).
 */
data class OlmRecord(
    val v: Int = 1,
    val pairingId: String,
    val role: String,
    var account: String,
    var gen: Long,
    var fk: String,
    var sent: SentKeys? = null,
    var partner: Partner? = null,
    var advertised: Boolean = false,
    var session: String? = null,
    var sid: String? = null,
    var prev: String? = null,
    var prevSid: String? = null,
    var olmOnly: Boolean = false,
    var lock: Boolean = false,
    var needStart: Boolean = false,
    var awaitingSince: Long = 0,
    var oweReply: Boolean = false,
    var oweReset: Boolean = false,
    var retired: MutableList<String> = mutableListOf(),
    var seen: MutableList<String> = mutableListOf(),
    var notices: MutableList<String> = mutableListOf(),
    /**
     * Content Olm opened whose relay row is not marked delivered yet (its ratchet key is spent): the
     * same row opens again from here after a crash, never as a duplicate. Dropped by
     * [OlmChannel.delivered]. Written only when non-empty (Swift: optional `held`).
     */
    var held: MutableList<HeldRow> = mutableListOf(),
) {
    data class HeldRow(val id: String, val type: String, val d: String)
    /** [at]: when it was queued (ms); an unanswered announcement goes again (OlmChannel.AWAIT_RETRY_MS). */
    data class SentKeys(val gen: Long, val tier: OlmTier, val fk: String, val at: Long = 0)
    data class Partner(val ik: String, val sk: String, val fk: String, val gen: Long, val tier: OlmTier)

    fun copyDeep(): OlmRecord = copy(retired = retired.toMutableList(), seen = seen.toMutableList(),
        notices = notices.toMutableList(), held = held.toMutableList())

    fun toJson(): JSONObject {
        val o = JSONObject()
        o.put("v", v); o.put("pairingId", pairingId); o.put("role", role); o.put("account", account)
        o.put("gen", gen); o.put("fk", fk)
        sent?.let { o.put("sent", JSONObject().put("gen", it.gen).put("tier", it.tier.wire).put("fk", it.fk).put("at", it.at)) }
        partner?.let {
            o.put("partner", JSONObject().put("ik", it.ik).put("sk", it.sk).put("fk", it.fk)
                .put("gen", it.gen).put("tier", it.tier.wire))
        }
        o.put("advertised", advertised)
        session?.let { o.put("session", it) }
        sid?.let { o.put("sid", it) }
        prev?.let { o.put("prev", it) }
        prevSid?.let { o.put("prevSid", it) }
        o.put("olmOnly", olmOnly); o.put("lock", lock); o.put("needStart", needStart)
        o.put("awaitingSince", awaitingSince); o.put("oweReply", oweReply); o.put("oweReset", oweReset)
        o.put("retired", JSONArray(retired)); o.put("seen", JSONArray(seen)); o.put("notices", JSONArray(notices))
        if (held.isNotEmpty()) {
            o.put("held", JSONArray(held.map { JSONObject().put("id", it.id).put("type", it.type).put("d", it.d) }))
        }
        return o
    }

    companion object {
        private fun JSONObject.str(k: String): String? = if (has(k) && !isNull(k)) getString(k) else null
        private fun JSONArray?.strings(): MutableList<String> =
            if (this == null) mutableListOf() else MutableList(length()) { getString(it) }

        fun fromJson(o: JSONObject): OlmRecord = OlmRecord(
            v = o.getInt("v"),
            pairingId = o.getString("pairingId"),
            role = o.getString("role"),
            account = o.getString("account"),
            gen = o.getLong("gen"),
            fk = o.getString("fk"),
            sent = o.optJSONObject("sent")?.let {
                SentKeys(it.getLong("gen"), OlmTier.of(it.getString("tier"))!!, it.getString("fk"), it.optLong("at", 0))
            },
            partner = o.optJSONObject("partner")?.let {
                Partner(it.getString("ik"), it.getString("sk"), it.getString("fk"), it.getLong("gen"),
                    OlmTier.of(it.getString("tier"))!!)
            },
            advertised = o.getBoolean("advertised"),
            session = o.str("session"), sid = o.str("sid"), prev = o.str("prev"), prevSid = o.str("prevSid"),
            olmOnly = o.getBoolean("olmOnly"), lock = o.getBoolean("lock"), needStart = o.getBoolean("needStart"),
            awaitingSince = o.getLong("awaitingSince"), oweReply = o.getBoolean("oweReply"),
            oweReset = o.getBoolean("oweReset"),
            retired = o.optJSONArray("retired").strings(), seen = o.optJSONArray("seen").strings(),
            notices = o.optJSONArray("notices").strings(),
            held = o.optJSONArray("held")?.let { a ->
                MutableList(a.length()) {
                    val h = a.getJSONObject(it)
                    HeldRow(h.getString("id"), h.getString("type"), h.getString("d"))
                }
            } ?: mutableListOf(),
        )
    }
}

/** Read-only access (what a second process would get; Android has none today, see OlmChannel). */
interface OlmRecordReader {
    fun load(pairingId: String): OlmRecord?
    /** 32-byte key the vodozemac pickles are encrypted with. Device-only. */
    fun pickleKey(): ByteArray
}

/** The app's store. Only [OlmChannel] writes it. */
interface OlmRecordStore : OlmRecordReader {
    fun save(record: OlmRecord)
    fun delete(pairingId: String)

    /** Every pairing's record (unpair, delete-all: the pairing id may already be gone). The device key stays. */
    fun deleteAll()
}

open class OlmStoreException(message: String) : Exception(message)

/**
 * The key that seals the Olm state is there but cannot be used NOW (a Keystore hiccup:
 * KeyStoreException, UnrecoverableKeyException, ProviderException, StrongBox busy). Never a reason
 * to make a new key or a new identity: Olm stays "not ready" and the relay tries again at its next
 * pass. Review 2026-12-20.
 */
class OlmKeyUnavailableException(message: String, cause: Throwable? = null) : OlmStoreException(message) {
    init { cause?.let { initCause(it) } }
}

/** Seals bytes with a key that never leaves this device. */
interface StateCipher {
    fun seal(plain: ByteArray, aad: ByteArray): ByteArray
    fun open(sealed: ByteArray, aad: ByteArray): ByteArray
}

/** The three Android Keystore calls a key lookup makes. A seam: JVM tests cannot run the Keystore. */
interface AesKeyStore {
    /** The key under [alias], or null. Throws when the Keystore cannot answer (transient). */
    fun entry(alias: String): SecretKey?
    fun contains(alias: String): Boolean
    fun generate(alias: String): SecretKey
}

/**
 * The one rule for a Keystore key that protects stored data: make it ONLY when the alias is absent.
 * Generating under an alias that exists REPLACES the key, and everything sealed under the old one is
 * lost; a Keystore that cannot answer, or answers "no entry" for an alias it lists, is a transient
 * state, never "gone". Returns null when absent and [create] is false.
 */
fun loadOrCreateAesKey(keys: AesKeyStore, alias: String, create: Boolean): SecretKey? {
    val found = try {
        keys.entry(alias)
    } catch (e: Exception) {
        throw OlmKeyUnavailableException("keystore read failed", e)
    }
    if (found != null) return found
    val present = try {
        keys.contains(alias)
    } catch (e: Exception) {
        throw OlmKeyUnavailableException("keystore contains failed", e)
    }
    if (present) throw OlmKeyUnavailableException("alias present but its key did not load")
    if (!create) return null
    return try {
        keys.generate(alias)
    } catch (e: Exception) {
        throw OlmKeyUnavailableException("keystore generate failed", e)
    }
}

/**
 * AES-256-GCM with a non-exportable Android Keystore key. Keystore keys are never in Auto Backup or
 * device-to-device transfer, so a copied file is unreadable elsewhere. Opening never makes a key;
 * sealing makes one only when there is none ([loadOrCreateAesKey]).
 */
class KeystoreStateCipher(
    private val alias: String = "pinky_olm_state_v1",
    private val keys: AesKeyStore,
) : StateCipher {
    override fun seal(plain: ByteArray, aad: ByteArray): ByteArray {
        val key = loadOrCreateAesKey(keys, alias, create = true)!!
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key)
        c.updateAAD(aad)
        return c.iv + c.doFinal(plain)
    }

    override fun open(sealed: ByteArray, aad: ByteArray): ByteArray {
        if (sealed.size < 12 + 16) throw OlmStoreException("short")
        // No key under the alias: whatever sealed this is gone for good (corrupt, not transient).
        val key = loadOrCreateAesKey(keys, alias, create = false) ?: throw OlmStoreException("no key")
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, sealed, 0, 12))
        c.updateAAD(aad)
        return c.doFinal(sealed, 12, sealed.size - 12)
    }
}

/**
 * Whether a failure to open sealed Olm state is PROOF it can never open (a different key, a dead
 * key, bytes that are not a sealed box). Anything else may pass, and is [OlmKeyUnavailableException].
 * KeyPermanentlyInvalidatedException is matched by name (no android.* in JVM tests).
 */
internal fun isPermanentOpenFailure(e: Throwable): Boolean = when {
    e is OlmKeyUnavailableException -> false
    e is OlmStoreException -> true // "short", "no key", "bad key"
    e is javax.crypto.AEADBadTagException -> true
    e is IllegalArgumentException -> true
    e.javaClass.simpleName == "KeyPermanentlyInvalidatedException" -> true
    else -> false
}

/** Software AES-GCM. JVM tests only. */
class SoftwareStateCipher(private val raw: ByteArray) : StateCipher {
    private val rng = SecureRandom()
    override fun seal(plain: ByteArray, aad: ByteArray): ByteArray {
        val iv = ByteArray(12).also(rng::nextBytes)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(raw, "AES"), GCMParameterSpec(128, iv))
        c.updateAAD(aad)
        return iv + c.doFinal(plain)
    }

    override fun open(sealed: ByteArray, aad: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(raw, "AES"), GCMParameterSpec(128, sealed, 0, 12))
        c.updateAAD(aad)
        return c.doFinal(sealed, 12, sealed.size - 12)
    }
}

/**
 * Records as files under the app's no-backup directory, sealed with [StateCipher]. The pickle key
 * is 32 random bytes, sealed the same way. Atomic replace (write temp, rename).
 */
class FileOlmStore(val directory: File, private val cipher: StateCipher) : OlmRecordStore {
    private val rng = SecureRandom()

    companion object {
        const val DIR = "olm"
    }

    fun fileFor(pairingId: String): File {
        val h = MessageDigest.getInstance("SHA-256").digest(pairingId.toByteArray()).copyOf(16)
            .joinToString("") { "%02x".format(it) }
        return File(directory, "olm-$h.bin")
    }

    private fun writeAtomic(f: File, bytes: ByteArray) {
        directory.mkdirs()
        val tmp = File(directory, f.name + ".tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(f)) {
            f.delete()
            if (!tmp.renameTo(f)) throw OlmStoreException("rename failed")
        }
    }

    /**
     * The pickle key. Made only when there is no file. A file that cannot be opened NOW throws
     * [OlmKeyUnavailableException] and is left alone. A file that can never open (a different or dead
     * Keystore key, damaged bytes) is real corruption: a new pickle key, so the records under the old
     * one read as unusable and OlmChannel starts a new identity, which the partner answers with a new
     * session (OLM-V1-SPEC §4 identity change). Before 2026-12-20 that case threw forever and Olm
     * never came back.
     */
    @Synchronized
    override fun pickleKey(): ByteArray {
        val f = File(directory, "pickle.key")
        val aad = "olm-pickle-key-v1".toByteArray()
        if (f.exists()) {
            try {
                return cipher.open(f.readBytes(), aad).also { if (it.size != 32) throw OlmStoreException("bad key") }
            } catch (e: Exception) {
                if (!isPermanentOpenFailure(e)) {
                    throw (e as? OlmKeyUnavailableException) ?: OlmKeyUnavailableException("pickle key unreadable now", e)
                }
            }
        }
        val k = ByteArray(32).also(rng::nextBytes)
        writeAtomic(f, cipher.seal(k, aad))
        return k
    }

    override fun load(pairingId: String): OlmRecord? {
        val f = fileFor(pairingId)
        if (!f.exists()) return null
        val plain = try {
            cipher.open(f.readBytes(), pairingId.toByteArray())
        } catch (e: Exception) {
            // Only proof of corruption is "corrupt" (OlmChannel then starts a new identity over it).
            // A Keystore that cannot answer now must not cost the couple their session.
            if (isPermanentOpenFailure(e)) throw OlmStoreException("corrupt")
            throw (e as? OlmKeyUnavailableException) ?: OlmKeyUnavailableException("record unreadable now", e)
        }
        val r = OlmRecord.fromJson(JSONObject(String(plain, Charsets.UTF_8)))
        if (r.pairingId != pairingId) throw OlmStoreException("corrupt")
        return r
    }

    override fun save(record: OlmRecord) {
        writeAtomic(fileFor(record.pairingId),
            cipher.seal(record.toJson().toString().toByteArray(Charsets.UTF_8), record.pairingId.toByteArray()))
    }

    override fun delete(pairingId: String) {
        fileFor(pairingId).delete()
    }

    override fun deleteAll() {
        directory.listFiles { f -> f.name.startsWith("olm-") }?.forEach { it.delete() }
    }
}

/** In memory, tests. `failWrites` simulates a full disk. */
class MemoryOlmStore(private val key: ByteArray = ByteArray(32) { 9 }) : OlmRecordStore {
    private val records = mutableMapOf<String, String>()
    var failWrites = false
    var writes = 0
        private set

    @Synchronized override fun load(pairingId: String): OlmRecord? =
        records[pairingId]?.let { OlmRecord.fromJson(JSONObject(it)) }

    override fun pickleKey(): ByteArray = key

    @Synchronized override fun save(record: OlmRecord) {
        if (failWrites) throw OlmStoreException("write failed")
        records[record.pairingId] = record.toJson().toString()
        writes++
    }

    @Synchronized override fun deleteAll() {
        records.clear()
    }

    @Synchronized override fun delete(pairingId: String) {
        records.remove(pairingId)
    }

    @Synchronized fun raw(pairingId: String): String? = records[pairingId]
}
