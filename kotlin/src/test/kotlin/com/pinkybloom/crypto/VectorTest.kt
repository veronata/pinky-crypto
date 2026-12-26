// SPDX-License-Identifier: Apache-2.0
//
// Runs every shared vector in ../vectors against the Kotlin (Tink + javax.crypto) reference code.
package com.pinkybloom.crypto

import com.google.crypto.tink.subtle.X25519
import com.pinkybloom.relay.CallSignal
import com.pinkybloom.relay.PinkyCrypto
import com.pinkybloom.relay.RelayAuth
import com.pinkybloom.relay.auth.RelayAuthProvider
import com.pinkybloom.relay.auth.RelayFn
import com.pinkybloom.relay.media.MediaV2Crypto
import com.pinkybloom.relay.pairing.KeyInLink
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.security.MessageDigest
import java.util.Base64

private val vectorsDir = File(System.getProperty("pinky.vectors") ?: "../vectors")
private fun load(name: String) = JSONObject(File(vectorsDir, name).readText(Charsets.UTF_8))
private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }
private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
private fun b64(s: String): ByteArray = Base64.getDecoder().decode(s)
private fun ByteArray.b64(): String = Base64.getEncoder().encodeToString(this)
private fun JSONObject.optStr(k: String): String? = if (isNull(k) || !has(k)) null else getString(k)
private fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }
private fun sha256(b: ByteArray) = hex(MessageDigest.getInstance("SHA-256").digest(b))

class CoreCryptoVectorTest {

    @Test
    fun appFixtureKeysAndDerivations() {
        val fx = load("interop-vectors-crypto.json")
        val keys = fx.getJSONObject("keys")
        val privA = unhex(keys.getString("privateAHex"))
        val privB = unhex(keys.getString("privateBHex"))
        val pubA = PinkyCrypto.publicKey(privA)!!
        val pubB = PinkyCrypto.publicKey(privB)!!
        assertEquals(keys.getString("publicABase64"), pubA.b64())
        assertEquals(keys.getString("publicBBase64"), pubB.b64())
        val s = PinkyCrypto.deriveSharedSecret(privA, pubB)!!
        assertEquals(keys.getString("sessionKeyHex"), hex(s))
        assertArrayEquals(s, PinkyCrypto.deriveSharedSecret(privB, pubA))
        assertEquals(keys.getString("pairingID"), PinkyCrypto.generatePairingID(pubB, pubA))
        assertEquals(keys.getString("relayAuthKeyHex"), hex(PinkyCrypto.deriveRelayAuthKey(s)))
        assertEquals(keys.getString("verificationCode"), PinkyCrypto.deriveVerificationCode(s))
        assertEquals(fx.getJSONObject("sha256Hex").getString("output"), PinkyCrypto.sha256Hex(fx.getJSONObject("sha256Hex").getString("input")))
        for (g in fx.getJSONArray("gcm").objects()) {
            val sealed = PinkyCrypto.encryptWithNonce(g.getString("plaintext").toByteArray(), s, unhex(g.getString("nonceHex")))
            assertEquals(g.getString("combinedBase64"), sealed.b64())
            assertEquals(g.getString("plaintext"), PinkyCrypto.decryptMessage(g.getString("combinedBase64"), s))
        }
    }

    @Test
    fun keyAgreement() {
        val v = load("pinky-crypto-vectors.json")
        val cases = v.getJSONArray("keyAgreement").objects()
        assertEquals(3, cases.size)
        for (c in cases) {
            val name = c.getString("name")
            val a = unhex(c.getString("privateAHex"))
            val b = unhex(c.getString("privateBHex"))
            val pubA = PinkyCrypto.publicKey(a)!!
            val pubB = PinkyCrypto.publicKey(b)!!
            assertEquals(name, c.getString("publicABase64"), pubA.b64())
            assertEquals(name, c.getString("publicBBase64"), pubB.b64())
            assertEquals(name, c.getString("x25519SharedHex"), hex(X25519.computeSharedSecret(a, pubB)))
            val s = PinkyCrypto.deriveSharedSecret(b, pubA)!!
            assertEquals(name, c.getString("sessionKeyHex"), hex(s))
            assertEquals(name, c.getString("pairingID"), PinkyCrypto.generatePairingID(pubA, pubB))
            assertEquals(name, c.getString("relayAuthKeyHex"), hex(PinkyCrypto.deriveRelayAuthKey(s)))
            assertEquals(name, c.getString("verificationCode"), PinkyCrypto.deriveVerificationCode(s))
            assertEquals(name, c.getString("checkPayload"), KeyInLink.checkPayload(s))
        }
        val a = unhex(cases[0].getString("privateAHex"))
        for (l in v.getJSONArray("lowOrderPublicKeys").objects()) {
            assertNull(l.getString("name"), PinkyCrypto.deriveSharedSecret(a, unhex(l.getString("publicKeyHex"))))
        }
    }

    @Test
    fun pairingIdUnsignedOrder() {
        for (c in load("pinky-crypto-vectors.json").getJSONArray("pairingId").objects()) {
            val a = b64(c.getString("aBase64"))
            val b = b64(c.getString("bBase64"))
            assertEquals(c.getString("name"), c.getString("pairingID"), PinkyCrypto.generatePairingID(a, b))
            assertEquals(c.getString("name"), c.getString("pairingID"), PinkyCrypto.generatePairingID(b, a))
        }
    }

    @Test
    fun gcm() {
        val gcm = load("pinky-crypto-vectors.json").getJSONObject("gcm")
        val key = unhex(gcm.getString("keyHex"))
        for (c in gcm.getJSONArray("cases").objects()) {
            val sealed = PinkyCrypto.encryptWithNonce(unhex(c.getString("plaintextHex")), key, unhex(c.getString("nonceHex")))
            assertEquals(c.getString("name"), c.getString("combinedBase64"), sealed.b64())
            assertEquals(c.getString("name"), c.getString("plaintextHex"), hex(PinkyCrypto.decrypt(b64(c.getString("combinedBase64")), key)!!))
        }
        for (f in gcm.getJSONArray("mustFail").objects()) {
            assertNull(f.getString("name"), PinkyCrypto.decrypt(b64(f.getString("combinedBase64")), key))
        }
        val one = PinkyCrypto.encryptMessage("same", key)!!
        val two = PinkyCrypto.encryptMessage("same", key)!!
        assertNotEquals("random nonce per message", one, two)
        assertEquals("same", PinkyCrypto.decryptMessage(one, key))
    }

    @Test
    fun verificationCodes() {
        for (c in load("pinky-crypto-vectors.json").getJSONArray("verificationCodes").objects()) {
            assertEquals(c.getString("code"), PinkyCrypto.deriveVerificationCode(unhex(c.getString("sessionKeyHex"))))
        }
    }

    @Test
    fun callFingerprintBinding() {
        val v = load("pinky-crypto-vectors.json")
        val ck = v.getJSONObject("callKeyExchange")
        val key = unhex(ck.getString("sessionKeyHex"))
        for (m in ck.getJSONArray("macs").objects()) {
            val pv = m.getString("publicValueUtf8").toByteArray()
            assertEquals(m.getString("macBase64"), PinkyCrypto.callKeyExchangeMac(pv, m.getString("callId"), m.getString("role"), key))
            assertTrue(PinkyCrypto.verifyCallKeyExchangeMac(m.getString("macBase64"), pv, m.getString("callId"), m.getString("role"), key))
        }
        for (c in ck.getJSONArray("fingerprintChecks").objects()) {
            val s = c.getJSONObject("signal")
            val signal = CallSignal(
                callId = s.getString("callId"),
                sdp = s.optStr("sdp"),
                dtlsFingerprint = s.optStr("dtlsFingerprint"),
                fingerprintMac = s.optStr("fingerprintMac"),
                senderRole = s.getString("senderRole"),
            )
            assertEquals(c.getString("name"), c.getBoolean("expect"), CallSignal.verifyFingerprint(signal, key, c.getString("ownRole")))
        }
        for (c in ck.getJSONArray("sdpFingerprints").objects()) {
            assertEquals(c.getString("name"), c.optStr("fingerprint"), CallSignal.fingerprintFromSdp(c.getString("sdp")))
        }
        val div = v.getJSONObject("knownDivergences")
        for (d in div.getJSONArray("sdpFingerprint").objects()) {
            assertEquals(d.getString("name"), d.optStr("kotlin"), CallSignal.fingerprintFromSdp(d.getString("sdp")))
        }
        for (d in div.getJSONArray("callKeyExchangeMacEncoding").objects()) {
            assertEquals(
                d.getString("name"), d.getBoolean("kotlin"),
                PinkyCrypto.verifyCallKeyExchangeMac(d.getString("macBase64"), d.getString("publicValueUtf8").toByteArray(), d.getString("callId"), d.getString("role"), key),
            )
        }
    }
}

class RelayAuthVectorTest {

    private fun fnFor(canonical: String): RelayFn =
        RelayFn.entries.firstOrNull { it.canonicalName == canonical } ?: throw AssertionError("no RelayFn for $canonical")

    /** canonical + MAC; with a session key, the app's whole signing path through [RelayAuthProvider] too. */
    private fun check(vec: JSONObject, pairingId: String, relayKey: ByteArray) {
        val fn = vec.getString("fn")
        val role = vec.optStr("role")?.ifEmpty { null }
        val digest = vec.optStr("argDigest")?.ifEmpty { null }
        val ts = vec.getLong("authTs")
        val canonical = RelayAuth.canonical(fn, pairingId, role, digest, vec.getString("authNonce"), ts)
        assertEquals(fn, vec.getString("canonical"), canonical)
        assertEquals(fn, vec.getString("macBase64"), PinkyCrypto.relayAuthMAC(canonical, relayKey))
        val provider = RelayAuthProvider(now = { ts }, nonceGenerator = { vec.getString("authNonce") })
        val args = provider.authArgsFor(pairingId, relayKey, fnFor(fn), role, digest)
        assertEquals(fn, vec.getString("macBase64"), args["authMac"])
        assertEquals(fn, ts.toDouble(), args["authTs"])
        assertEquals(fn, vec.getString("authNonce"), args["authNonce"])
    }

    @Test
    fun appFixture() {
        val fx = load("interop-vectors-crypto.json")
        val keys = fx.getJSONObject("keys")
        for (r in fx.getJSONArray("relayAuth").objects()) check(r, keys.getString("pairingID"), unhex(keys.getString("relayAuthKeyHex")))
        val chat = fx.getJSONArray("gcm").getJSONObject(1).getString("combinedBase64")
        assertEquals(fx.getJSONArray("relayAuth").getJSONObject(0).getString("argDigest"), RelayAuth.sendMessageArgDigest("chat", chat))
    }

    @Test
    fun callLogVectors() {
        val fx = load("relay-auth-calls-vectors.json")
        for (r in fx.getJSONArray("vectors").objects()) {
            assertEquals(r.getString("wirePath"), fnFor(r.getString("fn")).wirePath)
            check(r, fx.getString("pairingId"), unhex(fx.getString("relayAuthKeyHex")))
        }
    }

    @Test
    fun pinkyCryptoRelayVectors() {
        val v = load("pinky-crypto-vectors.json")
        val ra = v.getJSONObject("relayAuth")
        assertEquals(ra.getString("relayAuthKeyHex"), hex(PinkyCrypto.deriveRelayAuthKey(unhex(v.getString("sessionKeyHex")))))
        val vectors = ra.getJSONArray("vectors").objects()
        assertEquals(17, vectors.size)
        var helpersChecked = 0
        for (r in vectors) {
            r.optStr("argDigestInput")?.let { assertEquals(r.getString("fn"), r.getString("argDigest"), PinkyCrypto.sha256Hex(it)) }
            val helper = r.optJSONObject("helper")
            if (helper != null) {
                val a = helper.getJSONArray("args")
                fun str(i: Int): String? = if (a.isNull(i)) null else a.getString(i)
                fun list(i: Int): List<String> = a.getJSONArray(i).let { arr -> (0 until arr.length()).map { arr.getString(it) } }
                // Each app-side digest helper must produce the digest the vector pins.
                val computed = when (helper.getString("name")) {
                    "sendMessage" -> RelayAuth.sendMessageArgDigest(str(0)!!, str(1)!!)
                    "messageIds" -> RelayAuth.markMessagesDeliveredArgDigest(list(0))
                    "rowIds" -> RelayAuth.rowIdsArgDigest(list(0))
                    "storageId" -> RelayAuth.storageIdArgDigest(str(0)!!)
                    "sealedSize" -> RelayAuth.sealedSizeArgDigest(a.getLong(0))
                    "presignParts" -> RelayAuth.presignPartsArgDigest(str(0)!!, a.getJSONArray(1).let { arr -> (0 until arr.length()).map { arr.getInt(it) } })
                    "objectKey" -> RelayAuth.objectKeyArgDigest(str(0)!!)
                    "millis" -> RelayAuth.millisArgDigest(a.getLong(0))
                    "registerDeviceToken" -> RelayAuth.registerDeviceTokenArgDigest(str(0)!!, str(1), str(2), str(3))
                    "togetherInvite" -> RelayAuth.togetherInviteArgDigest(str(0)!!)
                    "taskPushOptIn" -> RelayAuth.taskPushOptInArgDigest(a.getBoolean(0))
                    "checkinSchedule" -> RelayAuth.checkinScheduleArgDigest(a.getBoolean(0), str(1)!!, a.getInt(2), a.getInt(3), a.getInt(4), a.getInt(5))
                    "callPush" -> RelayAuth.callPushArgDigest(str(0)!!, str(1)!!)
                    "callToken" -> RelayAuth.callTokenArgDigest(str(0)!!)
                    else -> throw AssertionError("unknown helper ${helper.getString("name")}")
                }
                assertEquals(r.getString("fn"), r.getString("argDigest"), computed)
                helpersChecked++
            }
            check(r, ra.getString("pairingId"), unhex(ra.getString("relayAuthKeyHex")))
        }
        assertEquals(14, helpersChecked)
    }
}

class KeyInLinkVectorTest {

    @Test
    fun cases() {
        val v = load("key-in-link-vectors.json")
        val session = unhex(v.getString("sessionKeyHex"))
        assertEquals(v.getString("checkPayload"), KeyInLink.checkPayload(session))
        assertEquals(KeyInLink.CheckResult.MATCH, KeyInLink.compareCheck(" ${v.getString("checkPayload")}\n", session))
        assertEquals(KeyInLink.CheckResult.MISMATCH, KeyInLink.compareCheck("pinkypair-check:AAAAAAAAAAAAAAAAAAAAAA", session))
        for (c in v.getJSONArray("cases").objects()) {
            val name = c.getString("name")
            val initPub = PinkyCrypto.publicKey(unhex(c.getJSONObject("initiator").getString("privateKeyHex")))!!
            val respPub = PinkyCrypto.publicKey(unhex(c.getJSONObject("responder").getString("privateKeyHex")))!!
            assertEquals(name, c.getJSONObject("responder").getString("publicKeyBase64Url"), KeyInLink.b64url(respPub))
            val token = unhex(c.getString("tokenHex"))
            val secret = unhex(c.getString("inPersonSecretHex"))
            val frag = KeyInLink.Fragment(initPub, token, secret)
            assertEquals(name, c.getString("fragment"), frag.encode())
            assertEquals(name, c.getString("qrFragment"), frag.encodeForQr())
            assertEquals(name, frag.withoutInPersonSecret(), KeyInLink.parseFragmentFromUrl(c.getString("inviteUrl")))
            assertEquals(name, frag.withoutInPersonSecret(), KeyInLink.parseFragmentFromUrl(c.getString("sharedLinkUrl")))
            assertEquals(name, frag, KeyInLink.parseFragmentFromUrl(c.getString("qrUrl")))
            val sid = c.getString("sessionId")
            assertEquals(name, c.getString("keyProofMessageHex"), hex(KeyInLink.keyProofMessage(sid, initPub, respPub)))
            assertEquals(name, c.getString("keyProof"), KeyInLink.keyProof(token, sid, initPub, respPub))
            assertEquals(name, c.getString("keyProofIfKeysSwapped"), KeyInLink.keyProof(token, sid, respPub, initPub))
            assertTrue(name, KeyInLink.verifyKeyProof(c.getString("keyProof"), token, sid, initPub, respPub))
            assertFalse(name, KeyInLink.verifyKeyProof(c.getString("keyProof"), token, sid, initPub, initPub))
            assertFalse(name, KeyInLink.verifyKeyProof(c.getString("keyProofIfKeysSwapped"), token, sid, initPub, respPub))
        }
        val fragments = v.getJSONObject("fragments")
        for (f in fragments.getJSONArray("valid").objects()) {
            val label = f.optStr("note") ?: f.getString("input")
            val p = KeyInLink.parseFragment(f.getString("input"))
            assertNotNull(label, p)
            assertEquals(label, f.getString("k"), KeyInLink.b64url(p!!.initiatorPublicKey))
            assertEquals(label, f.getString("t"), KeyInLink.b64url(p.token))
            assertEquals(label, f.optStr("s"), p.inPersonSecret?.let(KeyInLink::b64url))
        }
        for (f in fragments.getJSONArray("invalid").objects()) {
            assertNull(f.getString("why"), KeyInLink.parseFragment(f.getString("input")))
        }
    }
}

class MediaV2VectorTest {

    private fun seeded(seed: String, length: Int): ByteArray {
        val out = ByteArray(length)
        var off = 0
        var ctr = 0
        while (off < length) {
            val block = MessageDigest.getInstance("SHA-256").digest("$seed:$ctr".toByteArray())
            val n = minOf(block.size, length - off)
            System.arraycopy(block, 0, out, off, n)
            off += n
            ctr++
        }
        return out
    }

    private fun plaintext(v: JSONObject): ByteArray =
        v.optStr("plaintextBase64")?.let(::b64) ?: seeded(v.getString("plaintextSeed"), v.getInt("plaintextLength"))

    @Test
    fun vectors() {
        val fx = load("media-v2-vectors.json")
        assertEquals(MediaV2Crypto.AAD_ASCII, fx.getString("aadAscii"))
        val list = fx.getJSONArray("vectors").objects()
        assertEquals(7, list.size)
        for (v in list) {
            val name = v.getString("name")
            val key = b64(v.getString("keyBase64"))
            val chunk = v.getInt("chunkSize")
            val len = v.getLong("plaintextLength")
            val plain = plaintext(v)
            assertEquals(name, v.getString("plaintextSha256"), sha256(plain))
            val sealed = MediaV2Crypto.encryptBytes(key, plain, chunk)
            assertEquals(name, v.getLong("sealedLength"), sealed.size.toLong())
            assertEquals(name, v.getLong("sealedLength"), MediaV2Crypto.sealedLength(len, chunk))
            assertEquals(name, v.getString("sealedSha256"), sha256(sealed))
            v.optStr("sealedBase64")?.let { assertEquals(name, it, sealed.b64()) }
            assertArrayEquals(name, plain, MediaV2Crypto.decryptBytes(key, sealed, len, chunk, v.getString("plaintextSha256")))
        }
    }

    @Test
    fun mustFail() {
        val list = load("media-v2-vectors.json").getJSONArray("mustFail").objects()
        assertEquals(4, list.size)
        for (v in list) {
            val key = b64(v.getString("keyBase64"))
            val sealed = b64(v.getString("sealedBase64"))
            val chunk = v.getInt("chunkSize")
            fun fails(size: Long) = try {
                MediaV2Crypto.decryptBytes(key, sealed, size, chunk); false
            } catch (_: MediaV2Crypto.MediaIntegrityException) {
                true
            }
            if (!fails(1000)) fail("${v.getString("name")} opened with the declared size")
            MediaV2Crypto.plainLengthOf(sealed.size.toLong(), chunk)?.let { if (!fails(it)) fail("${v.getString("name")} opened with an inferred size") }
        }
    }
}
