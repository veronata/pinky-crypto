// SPDX-License-Identifier: Apache-2.0
package com.pinkybloom.relay.pairing

import com.pinkybloom.relay.InteropFixtures.bytesToHex
import com.pinkybloom.relay.InteropFixtures.hexToBytes
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every derivation, envelope, must-fail, padding and check-QR value of the SHARED psk_v2 vector
 * (vectors/psk-v2-vectors.json, generated from the TS reference ts/src/pskV2.ts and also
 * asserted by Swift), read straight from the repo file.
 */
class PskV2VectorTest {

    private val vec: JSONObject by lazy { JSONObject(com.pinkybloom.relay.InteropFixtures.vector("psk-v2-vectors.json").readText()) }


    private fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }

    @Test
    fun `constants match`() {
        val c = vec.getJSONObject("constants")
        assertEquals(c.getString("pskSalt"), PskV2.PSK_SALT)
        assertEquals(c.getString("confirmSalt"), PskV2.CONFIRM_SALT)
        assertEquals(c.getString("confirmLabel"), PskV2.CONFIRM_LABEL)
        assertEquals(c.getString("aadLabel"), PskV2.AAD_LABEL)
        assertEquals(c.getString("wirePrefix"), PskV2.WIRE_PREFIX)
        assertEquals(c.getString("capability"), PskV2.CAPABILITY)
        assertEquals(c.getString("confirmKind"), PskV2.CONFIRM_KIND)
        assertEquals(c.getInt("padMin"), PskV2.PAD_MIN)
        assertEquals(c.getInt("padStep"), PskV2.PAD_STEP)
        assertEquals(c.getLong("shownTtlMillis"), PskV2.SHOWN_TTL_MILLIS)
    }

    @Test
    fun `derivation - K2, CK and both confirmation MACs`() {
        val cases = vec.getJSONArray("derivation").objects()
        assertTrue(cases.isNotEmpty())
        for (d in cases) {
            val k = hexToBytes(d.getString("sessionKeyHex"))
            val s = hexToBytes(d.getString("secretHex"))
            assertEquals(d.getString("ikmHex"), bytesToHex(k + s))
            val k2 = PskV2.messageKey(k, s)
            assertEquals(d.getString("name"), d.getString("messageKeyHex"), bytesToHex(k2))
            assertEquals(d.getString("confirmKeyHex"), bytesToHex(PskV2.confirmKey(k2)))
            for (c in d.getJSONArray("confirm").objects()) {
                val role = c.getString("senderRole")
                val pid = vec.getJSONObject("context").getString("pairingId")
                // The message is lp(label) ‖ lp(pairingId) ‖ lp(role); its pairingId is the context's.
                assertEquals(c.getString("messageHex"), bytesToHex(PskV2.confirmMessage(pid, role)))
                assertEquals(c.getString("mac"), PskV2.confirmMac(k, s, pid, role))
                assertTrue(PskV2.verifyConfirmMac(c.getString("mac"), k, s, pid, role))
                val other = if (role == "bloom") "bond" else "bloom"
                assertFalse("a reflected MAC must fail", PskV2.verifyConfirmMac(c.getString("mac"), k, s, pid, other))
            }
        }
    }

    @Test
    fun `envelopes - aad, padding, deterministic seal and open`() {
        val e = vec.getJSONObject("envelopes")
        val k2 = hexToBytes(e.getString("messageKeyHex"))
        val cases = e.getJSONArray("cases").objects()
        assertTrue(cases.size >= 2)
        for (c in cases) {
            val name = c.getString("name")
            val type = c.getString("messageType")
            val role = c.getString("senderRole")
            val pid = c.getString("pairingId")
            val plain = hexToBytes(c.getString("plaintextHex"))
            assertEquals(name, c.getString("aadHex"), bytesToHex(PskV2.aad(type, role, pid)))
            assertEquals(name, c.getInt("paddedLength"), PskV2.pad(plain).size)
            val wire = PskV2.sealWithNonce(k2, type, role, pid, plain, hexToBytes(c.getString("nonceHex")))
            assertEquals(name, c.getString("wire"), wire)
            assertArrayEquals(name, plain, PskV2.open(k2, type, role, pid, c.getString("wire")))
            // A random-nonce seal opens too.
            assertArrayEquals(name, plain, PskV2.open(k2, type, role, pid, PskV2.seal(k2, type, role, pid, plain)))
        }
    }

    @Test
    fun `envelopes - every mustFail case fails`() {
        val e = vec.getJSONObject("envelopes")
        val k2 = hexToBytes(e.getString("messageKeyHex"))
        val cases = e.getJSONArray("mustFail").objects()
        assertTrue(cases.size >= 10)
        for (c in cases) {
            assertNull(
                c.getString("name"),
                PskV2.open(k2, c.getString("messageType"), c.getString("senderRole"), c.getString("pairingId"), c.getString("wire")),
            )
        }
    }

    @Test
    fun `padding buckets`() {
        for (p in vec.getJSONArray("padding").objects()) {
            val n = p.getInt("plaintextLength")
            val padded = PskV2.pad(ByteArray(n) { 0x41 })
            assertEquals("len $n", p.getInt("paddedLength"), padded.size)
            assertEquals(n, PskV2.unpad(padded)!!.size)
        }
        assertNull(PskV2.unpad(ByteArray(256)))
        assertNull(PskV2.unpad(ByteArray(256).also { it[10] = 0x41 }))
    }

    @Test
    fun `check QR payload and every scan`() {
        val q = vec.getJSONObject("checkQr")
        val k = hexToBytes(q.getString("sessionKeyHex"))
        val s = hexToBytes(q.getString("secretHex"))
        assertEquals(q.getString("payload"), PskV2.checkPayloadWithSecret(k, s))
        val scans = q.getJSONArray("scans").objects()
        assertTrue(scans.size >= 8)
        for (scan in scans) {
            val name = scan.getString("name")
            val got = PskV2.parseCheckScan(scan.getString("text"), k)
            val want = scan.getString("result")
            when (got) {
                is PskV2.CheckScan.Match -> {
                    assertEquals(name, "match", want)
                    val wantS = if (scan.isNull("secretHex")) null else scan.getString("secretHex")
                    assertEquals(name, wantS, got.secret?.let { bytesToHex(it) })
                }
                PskV2.CheckScan.Mismatch -> assertEquals(name, "mismatch", want)
                PskV2.CheckScan.NotACheckCode -> assertEquals(name, "notACheckCode", want)
            }
        }
        // The key-in-link scanner still sees a check code (the prefix and first part are unchanged).
        assertEquals(PskV2.CheckScan.NotACheckCode, PskV2.parseCheckScan(null, k))
    }
}
