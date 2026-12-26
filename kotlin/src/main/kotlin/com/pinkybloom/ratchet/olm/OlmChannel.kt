// SPDX-License-Identifier: Apache-2.0
//
// From the Android apps (`OlmChannel.kt`; in the store releases since PinkyBloom 1.38.0 / PinkyBond 1.33.0).

package com.pinkybloom.ratchet.olm

import com.pinkybloom.ratchet.ffi.OlmCiphertext
import com.pinkybloom.ratchet.ffi.RatchetAccount
import com.pinkybloom.ratchet.ffi.RatchetSession
import com.pinkybloom.ratchet.ffi.preKeyInfo
import java.security.MessageDigest
import java.util.UUID

// The seam to the outer layer (same contract as Swift `OlmOuterSeal`).

class OlmBindingKey(val tier: OlmTier, val key: ByteArray)

sealed interface OlmOuterOpened {
    class Opened(val bytes: ByteArray) : OlmOuterOpened
    data object Refused : OlmOuterOpened
    data object Failed : OlmOuterOpened
}

/**
 * The outer envelope Olm sits inside: today's K, or psk_v2's K2 envelope. The relay service
 * implements it once per outer scheme.
 */
interface OlmOuterSeal {
    /** null: not now (psk_v2: a restored phone waiting for its scan). */
    fun seal(type: String, plaintext: ByteArray): String?
    fun open(type: String, ciphertext: String): OlmOuterOpened
    /** K2 when the pair is on the in-person key, else K. null: no pairing. */
    fun bindingKey(): OlmBindingKey?
    /** Keys a partner's announcement may verify under. On the in-person key: K2 only. */
    fun acceptedBindingKeys(): List<OlmBindingKey>
}

enum class OlmRole(val wire: String) {
    BLOOM("bloom"), BOND("bond");
    val partner: OlmRole get() = if (this == BLOOM) BOND else BLOOM
}

class OlmRow(val id: String, val type: String, val opened: ByteArray, val at: Double)
class OlmSealedRow(val id: String, val type: String, val ciphertext: String, val at: Double)

enum class OlmRefusal(val wire: String) {
    DOWNGRADE("downgrade"), TYPE_MISMATCH("typeMismatch"), IDENTITY_MISMATCH("identityMismatch"),
    BAD_KEYS("badKeys"), OUTER("outer")
}

enum class OlmFailure(val wire: String) {
    MALFORMED("malformed"), DECRYPT("decrypt"), UNKNOWN_SESSION("unknownSession"),
    NO_PARTNER_KEYS("noPartnerKeys"), OUTER("outer")
}

sealed interface OlmOpenResult {
    class Content(val plaintext: ByteArray) : OlmOpenResult {
        override fun equals(other: Any?) = other is Content && other.plaintext.contentEquals(plaintext)
        override fun hashCode() = plaintext.contentHashCode()
        override fun toString() = "content:" + String(plaintext, Charsets.UTF_8)
    }
    data object Control : OlmOpenResult { override fun toString() = "control" }
    data object Duplicate : OlmOpenResult { override fun toString() = "duplicate" }
    data class Refused(val why: OlmRefusal) : OlmOpenResult { override fun toString() = "refused:" + why.wire }
    data class Failed(val why: OlmFailure) : OlmOpenResult { override fun toString() = "failed:" + why.wire }
}

sealed interface OlmSealResult {
    data class Sealed(val ciphertext: String) : OlmSealResult
    data object NotNow : OlmSealResult
    data object Failed : OlmSealResult
}

enum class OlmStatus { OFF, WAITING, ON, REPAIRING }

data class OlmControl(val kind: String, val extra: Map<String, String>) {
    fun json(eventId: String = UUID.randomUUID().toString(),
             timestamp: Double = System.currentTimeMillis() / 1000.0): ByteArray =
        OlmWire.appEventJson(kind, extra, eventId, timestamp)
}

enum class OlmNotice(val wire: String) {
    PARTNER_CHANGED("partnerChanged");

    companion object {
        /** English; translated at the cut. */
        const val PARTNER_CHANGED_TEXT = "Your partner's phone changed. Your chat is still locked to your two phones."
        fun of(s: String) = entries.firstOrNull { it.wire == s }
    }
}

/**
 * olm_v1 for one pairing on one phone (spec/OLM-V1-SPEC.md). Port of Swift `OlmChannel`.
 *
 * ONE WRITER: both apps receive FCM in the app process (no `android:process` in either manifest), so
 * the relay service's single instance owns this object, and every state change holds its monitor and
 * persists before returning.
 */
class OlmChannel(
    val pairingId: String,
    val role: OlmRole,
    private val store: OlmRecordStore,
    private val outer: OlmOuterSeal,
    outerOnlyKinds: Set<String> = OlmWire.DEFAULT_OUTER_ONLY_KINDS,
    /** The chat backup said this pair used Olm: start sticky (never seal outer-only). */
    restored: Boolean = false,
    private val now: () -> Long = { System.currentTimeMillis() },
) {
    private val outerOnlyKinds = outerOnlyKinds + OlmWire.KEYS_KIND
    private val pk: ByteArray = store.pickleKey()
    private val lock = Any()
    /** [close]d: this pairing was forgotten (unpair); nothing may write its record again. */
    private var closed = false
    private var rec: OlmRecord
    private var account: RatchetAccount
    private var session: RatchetSession? = null
    private var prev: RatchetSession? = null

    var refusedCount = 0
        private set
    var refusedKeysCount = 0
        private set

    companion object {
        const val SEEN_LIMIT = 512
        const val RETIRED_LIMIT = 8
        const val HELD_LIMIT = 256
        const val HELD_BYTES_LIMIT = 4 * 1024 * 1024
        const val AWAIT_RETRY_MS = 10L * 60 * 1000

        fun forget(pairingId: String, store: OlmRecordStore) {
            runCatching { store.delete(pairingId) }
        }

        /** Every pairing's Olm state (unpair, delete-all). The device key stays. */
        fun forgetAll(store: OlmRecordStore) {
            runCatching { store.deleteAll() }
        }

        /**
         * A chat backup said this pair used Olm: give the restored phone a sticky record (a new
         * identity, `olmOnly`) so it never seals outer-only content the partner would refuse. The
         * session itself is rebuilt by the usual announcement exchange. True when the record exists.
         */
        fun seedRestored(pairingId: String, role: OlmRole, store: OlmRecordStore): Boolean = runCatching {
            OlmChannel(pairingId, role, store, NoOuter, restored = true)
            true
        }.getOrDefault(false)

        /** Seeding never seals or opens anything. */
        private object NoOuter : OlmOuterSeal {
            override fun seal(type: String, plaintext: ByteArray): String? = null
            override fun open(type: String, ciphertext: String): OlmOuterOpened = OlmOuterOpened.Failed
            override fun bindingKey(): OlmBindingKey? = null
            override fun acceptedBindingKeys(): List<OlmBindingKey> = emptyList()
        }

        /** The one fact a chat backup may carry about olm_v1 (never a key). */
        fun usesOlm(pairingId: String, reader: OlmRecordReader): Boolean {
            val rec = runCatching { reader.load(pairingId) }.getOrNull() ?: return false
            return rec.olmOnly || rec.lock || rec.sid != null
        }

        internal fun shortHash(d: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(d).copyOf(16).joinToString("") { "%02x".format(it) }
    }

    init {
        var existed = false
        val loaded: OlmRecord? = try {
            store.load(pairingId)
        } catch (e: OlmKeyUnavailableException) {
            throw e // the record may be fine, its key just cannot be read now: not ready, try later
        } catch (_: Exception) {
            existed = true // corrupt: a new identity (the protocol's reset), the pair stays on Olm
            null
        }
        val acc = loaded?.takeIf { it.role == role.wire }?.let {
            runCatching { RatchetAccount.fromPickle(it.account, pk) }.getOrNull()
        }
        if (loaded != null && acc != null) {
            rec = loaded
            account = acc
            session = loaded.session?.let { runCatching { RatchetSession.fromPickle(it, pk) }.getOrNull() }
            prev = loaded.prev?.let { runCatching { RatchetSession.fromPickle(it, pk) }.getOrNull() }
            if (session == null) { rec.session = null; rec.sid = null }
            if (prev == null) { rec.prev = null; rec.prevSid = null }
            if (restored && !rec.olmOnly) {
                rec.olmOnly = true
                persist()
            }
        } else {
            existed = existed || loaded != null
            val a = RatchetAccount()
            val fk = a.generateFallbackKey()
            a.markKeysAsPublished()
            account = a
            rec = OlmRecord(pairingId = pairingId, role = role.wire, account = a.pickle(pk), gen = now(),
                fk = OlmWire.b64(fk), olmOnly = existed || restored)
            persist()
        }
    }

    val status: OlmStatus
        get() = synchronized(lock) {
            when {
                rec.olmOnly && (session == null || rec.awaitingSince > 0) -> OlmStatus.REPAIRING
                session != null && rec.lock -> OlmStatus.ON
                rec.advertised || rec.partner != null || session != null -> OlmStatus.WAITING
                else -> OlmStatus.OFF
            }
        }

    val record: OlmRecord get() = synchronized(lock) { rec.copyDeep() }

    val identityKey: ByteArray get() = runCatching { account.identityKeys().curve25519 }.getOrDefault(ByteArray(0))

    fun partnerCapabilities(caps: Set<String>) = synchronized(lock) {
        if (!caps.contains(OlmWire.CAPABILITY) || rec.advertised) return@synchronized
        rec.advertised = true
        runCatching { persist() }
        Unit
    }

    fun takeControl(): List<OlmControl> = synchronized(lock) {
        val bk = outer.bindingKey() ?: return@synchronized emptyList()
        val out = mutableListOf<OlmControl>()
        val before = rec.copyDeep()
        val t = now()
        if (role == OlmRole.BOND && rec.awaitingSince > 0 && t - rec.awaitingSince > AWAIT_RETRY_MS) rec.oweReset = true
        if (role == OlmRole.BOND && rec.olmOnly && session == null && rec.awaitingSince == 0L) rec.oweReset = true
        if (rec.advertised || rec.partner != null) {
            if (rec.oweReset) {
                runCatching { account.generateFallbackKey() }.getOrNull()?.let {
                    runCatching { account.markKeysAsPublished() }
                    rec.fk = OlmWire.b64(it)
                }
            }
            val stale = rec.sent?.let { it.gen != rec.gen || it.tier != bk.tier || it.fk != rec.fk } ?: true
            // Never answered: the announcement may have been lost (refused by the server), so send it again.
            val unanswered = rec.partner == null && (rec.sent?.let { t - it.at > AWAIT_RETRY_MS } ?: false)
            val ids = runCatching { account.identityKeys() }.getOrNull()
            val fk = OlmWire.canonicalBase64(rec.fk)
            if ((stale || unanswered || rec.oweReply || rec.oweReset) && ids != null && fk != null) {
                val keys = OlmKeys.signed(rec.gen, ids.curve25519, ids.ed25519, fk, bk.tier,
                    reply = rec.partner != null, reset = rec.oweReset, pairingId = pairingId,
                    senderRole = role.wire, pairingKey = bk.key)
                out += OlmControl(OlmWire.KEYS_KIND, keys.extra)
                rec.sent = OlmRecord.SentKeys(rec.gen, bk.tier, rec.fk, t)
                rec.oweReply = false
                if (rec.oweReset) {
                    rec.oweReset = false
                    rec.awaitingSince = t
                }
            }
        }
        val sid = rec.sid
        if (rec.needStart && sid != null && session != null) {
            out += OlmControl(OlmWire.START_KIND, mapOf("v" to "1", "sid" to sid))
            rec.needStart = false
        }
        if (rec != before && runCatching { persist() }.isFailure) {
            rec = before
            return@synchronized emptyList()
        }
        out
    }

    fun takeNotices(): List<OlmNotice> = synchronized(lock) {
        if (rec.notices.isEmpty()) return@synchronized emptyList()
        val n = rec.notices.mapNotNull(OlmNotice::of)
        rec.notices.clear()
        runCatching { persist() }
        n
    }

    // Seal

    fun seal(type: String, plaintext: ByteArray): OlmSealResult {
        if (type !in OlmWire.OLM_TYPES) return outerOnly(type, plaintext)
        val ev = if (type == "app_event" || type == "app_event_ephemeral") OlmWire.appEventKind(plaintext) else null
        if (ev != null && ev.first in outerOnlyKinds) return outerOnly(type, plaintext)

        val frame: ByteArray
        synchronized(lock) {
            if (session == null && role == OlmRole.BLOOM && rec.partner != null) {
                if (runCatching { createOutbound() }.isFailure) return OlmSealResult.Failed
            }
            val s = session
            val sid = rec.sid
            if (s == null || sid == null) {
                val mustWait = rec.olmOnly || rec.partner != null
                if (mustWait && role == OlmRole.BOND && rec.awaitingSince == 0L) rec.oweReset = true
                if (mustWait) runCatching { persist() }
                if (ev?.first == OlmWire.START_KIND) return OlmSealResult.Failed
                return if (mustWait) OlmSealResult.NotNow else outerOnly(type, plaintext)
            }
            val before = rec.copyDeep()
            val snapshot = runCatching { s.pickle(pk) }.getOrNull() ?: return OlmSealResult.Failed
            val ct = runCatching { s.encrypt(OlmWire.inner(type, plaintext)) }.getOrNull()
                ?: return OlmSealResult.Failed
            rec.olmOnly = true
            rec.needStart = false
            if (runCatching { persist() }.isFailure) {
                // Never send what was not persisted: put the ratchet back as it was.
                session = runCatching { RatchetSession.fromPickle(snapshot, pk) }.getOrNull()
                rec = before
                return OlmSealResult.Failed
            }
            frame = OlmWire.encodeFrame(OlmWire.Frame(ct.messageType.toInt(), sid, ct.body))
        }
        return outer.seal(type, frame)?.let { OlmSealResult.Sealed(it) } ?: OlmSealResult.NotNow
    }

    private fun outerOnly(type: String, plaintext: ByteArray): OlmSealResult =
        outer.seal(type, plaintext)?.let { OlmSealResult.Sealed(it) } ?: OlmSealResult.NotNow

    // Open

    fun openSealed(rows: List<OlmSealedRow>): List<OlmOpenResult> {
        val results = arrayOfNulls<OlmOpenResult>(rows.size)
        val inner = mutableListOf<OlmRow>()
        val index = mutableListOf<Int>()
        rows.forEachIndexed { i, r ->
            when (val o = outer.open(r.type, r.ciphertext)) {
                is OlmOuterOpened.Opened -> { inner += OlmRow(r.id, r.type, o.bytes, r.at); index += i }
                OlmOuterOpened.Refused -> results[i] = OlmOpenResult.Refused(OlmRefusal.OUTER)
                OlmOuterOpened.Failed -> results[i] = OlmOpenResult.Failed(OlmFailure.OUTER)
            }
        }
        open(inner).forEachIndexed { j, res -> results[index[j]] = res }
        return results.map { it ?: OlmOpenResult.Failed(OlmFailure.OUTER) }
    }

    /** Rows whose outer layer is already open. `at` order; lock judged from the batch start. */
    fun open(rows: List<OlmRow>): List<OlmOpenResult> = synchronized(lock) {
        val lockAtStart = rec.lock
        val opened = BooleanArray(1)
        val results = arrayOfNulls<OlmOpenResult>(rows.size)
        val order = rows.indices.sortedWith(compareBy({ rows[it].at }, { it }))
        for (i in order) results[i] = openOne(rows[i], lockAtStart, opened)
        if (opened[0]) rec.lock = true
        runCatching { persist() }
        results.map { it!! }
    }

    private fun openOne(row: OlmRow, lockAtStart: Boolean, opened: BooleanArray): OlmOpenResult {
        if (row.type !in OlmWire.OLM_TYPES) return OlmOpenResult.Content(row.opened)
        if (!OlmWire.isFrame(row.opened)) {
            if (row.type == "app_event") {
                OlmWire.appEventKind(row.opened)?.let { (kind, extra) ->
                    if (kind == OlmWire.KEYS_KIND) return handleKeys(extra)
                    if (kind in outerOnlyKinds) return OlmOpenResult.Content(row.opened)
                }
            }
            if (lockAtStart) {
                refusedCount++
                return OlmOpenResult.Refused(OlmRefusal.DOWNGRADE)
            }
            return OlmOpenResult.Content(row.opened)
        }
        val f = OlmWire.decodeFrame(row.opened) ?: return OlmOpenResult.Failed(OlmFailure.MALFORMED)
        if (row.id.isNotEmpty()) rec.held.firstOrNull { it.id == row.id && it.type == row.type }?.let {
            return OlmOpenResult.Content(OlmWire.canonicalBase64(it.d) ?: return OlmOpenResult.Failed(OlmFailure.MALFORMED))
        }
        val h = shortHash(f.body)
        if (h in rec.seen) return OlmOpenResult.Duplicate
        val msg = OlmCiphertext(f.messageType.toUByte(), f.body)

        val s = session
        val p = prev
        val plain: ByteArray? = when {
            f.sessionId == rec.sid && s != null -> runCatching { s.decrypt(msg) }.getOrNull()
            f.sessionId == rec.prevSid && p != null -> runCatching { p.decrypt(msg) }.getOrNull()
            f.messageType == 0 -> {
                val partner = rec.partner ?: return OlmOpenResult.Failed(OlmFailure.NO_PARTNER_KEYS)
                val pik = OlmWire.canonicalBase64(partner.ik) ?: return OlmOpenResult.Failed(OlmFailure.NO_PARTNER_KEYS)
                val info = runCatching { preKeyInfo(msg) }.getOrNull()
                if (info == null || info.sessionId != f.sessionId) return OlmOpenResult.Failed(OlmFailure.MALFORMED)
                if (!info.identityKey.contentEquals(pik)) return OlmOpenResult.Refused(OlmRefusal.IDENTITY_MISMATCH)
                val inbound = runCatching { account.createInboundSession(pik, msg) }.getOrNull()
                    ?: return OlmOpenResult.Failed(OlmFailure.DECRYPT)
                install(inbound.session, f.sessionId)
                rec.awaitingSince = 0
                rec.oweReset = false
                inbound.plaintext
            }
            else -> {
                if (f.sessionId !in rec.retired) startRepair()
                return OlmOpenResult.Failed(OlmFailure.UNKNOWN_SESSION)
            }
        }
        if (plain == null) return OlmOpenResult.Failed(OlmFailure.DECRYPT)
        remember(h)
        opened[0] = true
        val (t, payload) = OlmWire.splitInner(plain) ?: return OlmOpenResult.Refused(OlmRefusal.TYPE_MISMATCH)
        if (t != row.type) return OlmOpenResult.Refused(OlmRefusal.TYPE_MISMATCH)
        if (t == "app_event" && OlmWire.appEventKind(payload)?.first == OlmWire.START_KIND) return OlmOpenResult.Control
        if (row.id.isNotEmpty()) hold(row.id, t, payload)
        return OlmOpenResult.Content(payload)
    }

    private fun hold(id: String, type: String, payload: ByteArray) {
        rec.held.removeAll { it.id == id }
        rec.held.add(OlmRecord.HeldRow(id, type, OlmWire.b64(payload)))
        var bytes = rec.held.sumOf { it.d.length }
        while (rec.held.size > HELD_LIMIT || (bytes > HELD_BYTES_LIMIT && rec.held.size > 1)) {
            bytes -= rec.held.removeAt(0).d.length
        }
    }

    /** The relay marked these rows delivered: their held copies go. */
    fun delivered(rowIds: Collection<String>) = synchronized(lock) {
        val ids = rowIds.toSet()
        if (rec.held.removeAll { it.id in ids }) runCatching { persist() }
    }

    private fun handleKeys(extra: Map<String, String>): OlmOpenResult {
        val keys = OlmKeys.parse(extra)
        if (keys == null) {
            refusedKeysCount++
            return OlmOpenResult.Refused(OlmRefusal.BAD_KEYS)
        }
        val verified = outer.acceptedBindingKeys().any {
            it.tier == keys.tier && keys.verifies(pairingId, role.partner.wire, it.key)
        }
        if (!verified) {
            refusedKeysCount++
            return OlmOpenResult.Refused(OlmRefusal.BAD_KEYS)
        }
        val ik = OlmWire.b64(keys.ik)
        rec.partner?.let { p ->
            if (keys.gen < p.gen || (keys.gen == p.gen && p.ik != ik)) {
                refusedKeysCount++
                return OlmOpenResult.Refused(OlmRefusal.BAD_KEYS)
            }
        }
        val changed = rec.partner?.let { it.ik != ik } ?: false
        val isNew = rec.partner == null || changed
        if (changed) {
            rec.notices.add(OlmNotice.PARTNER_CHANGED.wire)
            val s = session
            val sid = rec.sid
            if (s != null && sid != null) {
                prev = s
                rec.prevSid = sid
                retire(sid)
            }
            session = null
            rec.sid = null
        }
        rec.partner = OlmRecord.Partner(ik, OlmWire.b64(keys.sk), OlmWire.b64(keys.fk), keys.gen, keys.tier)
        rec.advertised = true
        if (!keys.reply) rec.oweReply = true
        when (role) {
            OlmRole.BLOOM -> if (isNew || keys.reset || session == null) runCatching { createOutbound() }
            OlmRole.BOND -> if (isNew && session == null) rec.awaitingSince = now()
        }
        return OlmOpenResult.Control
    }

    private fun createOutbound() {
        val p = rec.partner ?: return
        val ik = OlmWire.canonicalBase64(p.ik) ?: return
        val fk = OlmWire.canonicalBase64(p.fk) ?: return
        val s = account.createOutboundSession(ik, fk)
        install(s, s.sessionId())
        rec.needStart = true
        rec.awaitingSince = 0
        rec.oweReset = false
    }

    private fun install(s: RatchetSession, sid: String) {
        val old = session
        val oldSid = rec.sid
        if (old != null && oldSid != null && oldSid != sid) {
            prev = old
            rec.prevSid = oldSid
            retire(oldSid)
        }
        session = s
        rec.sid = sid
        rec.olmOnly = true
    }

    private fun startRepair() {
        when (role) {
            OlmRole.BLOOM -> if (session == null && rec.partner != null) runCatching { createOutbound() }
            OlmRole.BOND -> if (rec.awaitingSince == 0L) rec.oweReset = true
        }
    }

    private fun retire(sid: String) {
        rec.retired.remove(sid)
        rec.retired.add(sid)
        while (rec.retired.size > RETIRED_LIMIT) rec.retired.removeAt(0)
    }

    private fun remember(h: String) {
        rec.seen.add(h)
        while (rec.seen.size > SEEN_LIMIT) rec.seen.removeAt(0)
    }

    /**
     * Unpair: after this returns, this instance never writes its record again (a seal, an open or
     * a status read still in flight would otherwise put a deleted pairing's keys back on disk).
     */
    fun close() = synchronized(lock) { closed = true }

    private fun persist() {
        if (closed) return
        rec.account = account.pickle(pk)
        rec.session = session?.pickle(pk)
        rec.prev = prev?.pickle(pk)
        if (session == null) rec.sid = null
        if (prev == null) rec.prevSid = null
        store.save(rec)
    }
}

/**
 * Read-only open, for a process that must never write (the iOS notification extension has one;
 * Android's FCM service runs in the app process and goes through [OlmChannel]). Kept for parity and
 * for any future second process.
 */
object OlmPeek {
    sealed interface Result {
        class Content(val plaintext: ByteArray) : Result
        data object Generic : Result
    }

    fun open(reader: OlmRecordReader, pairingId: String, type: String, opened: ByteArray, rowId: String? = null): Result {
        if (type !in OlmWire.OLM_TYPES) return Result.Content(opened)
        val rec = try { reader.load(pairingId) } catch (_: Exception) { return Result.Generic }
        if (!rowId.isNullOrEmpty()) {
            rec?.held?.firstOrNull { it.id == rowId && it.type == type }?.let { h ->
                OlmWire.canonicalBase64(h.d)?.let { return Result.Content(it) }
            }
        }
        if (!OlmWire.isFrame(opened)) return if (rec?.lock == true) Result.Generic else Result.Content(opened)
        if (rec == null) return Result.Generic
        val f = OlmWire.decodeFrame(opened) ?: return Result.Generic
        val pk = runCatching { reader.pickleKey() }.getOrNull() ?: return Result.Generic
        val pickle = when (f.sessionId) {
            rec.sid -> rec.session
            rec.prevSid -> rec.prev
            else -> null
        } ?: return Result.Generic
        val copy = runCatching { RatchetSession.fromPickle(pickle, pk) }.getOrNull() ?: return Result.Generic
        val plain = runCatching { copy.decrypt(OlmCiphertext(f.messageType.toUByte(), f.body)) }.getOrNull()
            ?: return Result.Generic
        val (t, payload) = OlmWire.splitInner(plain) ?: return Result.Generic
        return if (t == type) Result.Content(payload) else Result.Generic
    }
}
