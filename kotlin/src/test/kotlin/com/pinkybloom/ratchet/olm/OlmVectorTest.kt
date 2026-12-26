// SPDX-License-Identifier: Apache-2.0
package com.pinkybloom.ratchet.olm

import java.io.File
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * vectors/olm-v1-vectors.json (wire, made by Swift), olm-v1-transcript-ios.json (a live
 * exchange made by Swift, opened here) and olm-v1-transcript-android.json (made here with
 * -PwriteOlmVectors, opened by Swift). See Swift OlmVectorTests.
 */
class OlmVectorTest {
    private val docs get() = HostLib.vectors

    @Before fun host() = HostLib.assume()

    private fun JSONObject.strMap(): Map<String, String> = keys().asSequence().associateWith { getString(it) }
    private fun JSONArray.objs(): List<JSONObject> = List(length()) { getJSONObject(it) }

    @Test fun wireVectors() {
        val v = JSONObject(File(docs, "olm-v1-vectors.json").readText())
        val wire = v.getJSONObject("wire")
        for (c in wire.getJSONArray("lp").objs()) assertEquals(c.getString("hex"), OlmWire.lp(c.getString("in")).hex())
        for (c in wire.getJSONArray("bindingKey").objs()) {
            assertEquals(c.getString("keyHex"),
                OlmWire.bindingKey(OlmTier.of(c.getString("tier"))!!, c.getString("pairingKeyHex").unhex()).hex())
        }
        for (c in wire.getJSONArray("keys").objs()) {
            val extra = c.getJSONObject("extra").strMap()
            val keys = OlmKeys.parse(extra)!!
            val pid = c.getString("pairingId")
            val role = c.getString("senderRole")
            val key = c.getString("pairingKeyHex").unhex()
            assertEquals(c.getString("macInputHex"), keys.macInput(pid, role).hex())
            assertTrue(keys.verifies(pid, role, key))
            assertEquals(extra, OlmKeys.signed(keys.gen, keys.ik, keys.sk, keys.fk, keys.tier, keys.reply, keys.reset,
                pid, role, key).extra)
        }
        for (e in wire.getJSONArray("badKeysExtra").objs()) assertNull(e.toString(), OlmKeys.parse(e.strMap()))
        for (c in wire.getJSONArray("frames").objs()) {
            val f = OlmWire.Frame(c.getInt("t"), c.getString("sid"), Base64.getDecoder().decode(c.getString("bodyB64")))
            assertEquals(c.getString("hex"), OlmWire.encodeFrame(f).hex())
            assertEquals(f, OlmWire.decodeFrame(c.getString("hex").unhex()))
        }
        val bad = wire.getJSONArray("badFramesHex")
        for (i in 0 until bad.length()) assertNull(bad.getString(i), OlmWire.decodeFrame(bad.getString(i).unhex()))
        for (c in wire.getJSONArray("inner").objs()) {
            val d = OlmWire.inner(c.getString("type"), c.getString("payloadUtf8").toByteArray())
            assertEquals(c.getString("hex"), d.hex())
            assertEquals(c.getString("type"), OlmWire.splitInner(d)!!.first)
        }
        val badInner = wire.getJSONArray("badInnerHex")
        for (i in 0 until badInner.length()) assertNull(OlmWire.splitInner(badInner.getString(i).unhex()))
        val k = v.getJSONObject("constants")
        assertEquals(OlmWire.CAPABILITY, k.getString("capability"))
        val types = k.getJSONArray("olmTypes")
        assertEquals(OlmWire.OLM_TYPES, List(types.length()) { types.getString(it) }.toSet())
        assertEquals(OlmWire.KEYS_KIND, k.getString("keysKind"))
        assertEquals(OlmWire.START_KIND, k.getString("startKind"))
        assertEquals(OlmWire.MAGIC.hex(), k.getString("frameMagicHex"))
    }

    @Test fun transcriptFromIosOpensHere() = verify(JSONObject(File(docs, "olm-v1-transcript-ios.json").readText()))

    @Test fun transcriptFromAndroidOpensHere() {
        val f = File(docs, "olm-v1-transcript-android.json")
        if (System.getProperty("pinkyRatchet.writeOlmVectors") == "true") f.writeText(make().toString(2) + "\n")
        verify(JSONObject(f.readText()))
    }

    private fun verify(v: JSONObject) {
        val pid = v.getString("pairingId")
        val k = v.getString("kHex").unhex()
        val pk = v.getString("pickleKeyHex").unhex()
        for (role in listOf(OlmRole.BOND, OlmRole.BLOOM)) {
            val side = v.getJSONObject(role.wire)
            val rec = OlmRecord.fromJson(side.getJSONObject("record"))
            val store = MemoryOlmStore(pk)
            store.save(rec)
            val ch = OlmChannel(pid, role, store, FakeOuter(k), now = { 5_000 })
            assertEquals("record loaded as-is", rec.account, ch.record.account)
            val batches = side.getJSONArray("batches")
            val expect = side.getJSONArray("expect")
            assertTrue(batches.length() > 0)
            for (b in 0 until batches.length()) {
                val rows = batches.getJSONArray(b).objs().map {
                    OlmRow(it.getString("id"), it.getString("type"),
                        Base64.getDecoder().decode(it.getString("openedB64")), it.getDouble("at"))
                }
                val want = expect.getJSONArray(b).let { a -> List(a.length()) { a.getString(it) } }
                assertEquals("${role.wire} batch $b", want, ch.open(rows).map { it.toString() })
            }
        }
    }

    private val transcriptK = ByteArray(32) { (it * 5).toByte() }
    private val transcriptPairing = "7e57a1c0ffee00000000000000000002"

    /** Same script as Swift makeTranscript, made by the Kotlin code. */
    private fun make(): JSONObject {
        val bloom = Phone(OlmRole.BLOOM, transcriptPairing, transcriptK)
        val bond = Phone(OlmRole.BOND, transcriptPairing, transcriptK)
        val relay = Relay()
        bloom.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        bond.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        relay.flushControl(bond)
        relay.deliver(bloom)
        val bondBefore = bond.channel.record

        fun opened(rows: List<OlmSealedRow>) = JSONArray(rows.map { r ->
            val d = (bloom.outer.open(r.type, r.ciphertext) as OlmOuterOpened.Opened).bytes
            JSONObject().put("id", r.id).put("type", r.type).put("at", r.at)
                .put("openedB64", Base64.getEncoder().encodeToString(d))
        })
        relay.flushControl(bloom)
        for (i in 0 until 5) relay.sendText(bloom, "{\"text\":\"k$i\"}")
        relay.send(bloom, "snapshot", "{\"phase\":\"follicular\"}".toByteArray())
        val b1 = relay.take(bond).toMutableList()
        val a4 = b1[4]; val a5 = b1[5]
        b1[4] = OlmSealedRow(a4.id, a4.type, a4.ciphertext, a5.at)
        b1[5] = OlmSealedRow(a5.id, a5.type, a5.ciphertext, a4.at)
        val m1 = b1[3]
        b1 += OlmSealedRow(m1.id + "-again", m1.type, m1.ciphertext, relay.at + 1)
        val b1Results = bond.channel.openSealed(b1)
        relay.post(bloom, "chat", bloom.outer.seal("chat", "{\"text\":\"outer only\"}".toByteArray())!!)
        relay.sendText(bloom, "{\"text\":\"k5\"}")
        val b2 = relay.take(bond)
        val b2Results = bond.channel.openSealed(b2)

        val bloomBefore = bloom.channel.record
        relay.flushControl(bond)
        relay.sendText(bond, "{\"text\":\"kr0\"}")
        relay.send(bond, "app_event", OlmWire.appEventJson("reaction", mapOf("e" to "❤️"), "ev", 2.0))
        val r1 = relay.take(bloom)
        val r1Results = bloom.channel.openSealed(r1)

        fun strs(l: List<OlmOpenResult>) = JSONArray(l.map { it.toString() })
        return JSONObject()
            .put("meta", JSONObject().put("protocol", "olm_v1").put("madeBy", "android")
                .put("description", "A live olm_v1 exchange made by the Kotlin implementation. Load each record with pickleKeyHex, open each batch in order with open(rows), expect the results."))
            .put("pairingId", transcriptPairing)
            .put("kHex", transcriptK.hex())
            .put("pickleKeyHex", bond.store.pickleKey().hex())
            .put("bond", JSONObject().put("record", bondBefore.toJson())
                .put("batches", JSONArray(listOf(opened(b1), opened(b2))))
                .put("expect", JSONArray(listOf(strs(b1Results), strs(b2Results)))))
            .put("bloom", JSONObject().put("record", bloomBefore.toJson())
                .put("batches", JSONArray(listOf(opened(r1))))
                .put("expect", JSONArray(listOf(strs(r1Results)))))
    }
}
