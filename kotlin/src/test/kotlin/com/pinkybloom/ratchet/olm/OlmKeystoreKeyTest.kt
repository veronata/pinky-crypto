// SPDX-License-Identifier: Apache-2.0
package com.pinkybloom.ratchet.olm

import java.io.File
import java.nio.file.Files
import java.security.KeyStoreException
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/** A Keystore the test controls: software AES keys, and a failure to throw from every call. */
class FakeAesKeyStore : AesKeyStore {
    val keys = mutableMapOf<String, SecretKey>()
    var fail: (() -> Exception)? = null
    /** The alias is listed but its entry does not load (seen on some OEM Keystores). */
    var entryReturnsNull = false
    var generated = 0

    override fun entry(alias: String): SecretKey? {
        fail?.let { throw it() }
        return if (entryReturnsNull) null else keys[alias]
    }

    override fun contains(alias: String): Boolean {
        fail?.let { throw it() }
        return alias in keys
    }

    override fun generate(alias: String): SecretKey {
        generated++
        return SecretKeySpec(ByteArray(32) { (generated * 31 + it).toByte() }, "AES").also { keys[alias] = it }
    }
}

/**
 * The Olm state's Keystore key is made ONLY when its alias is absent. A Keystore that cannot answer
 * now (KeyStoreException, UnrecoverableKeyException, ProviderException, StrongBox busy, an alias
 * listed whose entry does not load) leaves the key, the records and the pickles alone, and Olm comes
 * back afterwards. Review 2026-12-20.
 */
class OlmKeystoreKeyTest {
    private lateinit var dir: File

    private val transient: List<() -> Exception> = listOf(
        { KeyStoreException("keystore busy") },
        { UnrecoverableKeyException("user not authenticated") },
        { ProviderException("StrongBox unavailable") },
        { IllegalStateException("keystore daemon gone") },
    )

    @Before fun setUp() {
        dir = Files.createTempDirectory("olm-keystore").toFile()
    }

    @After fun tearDown() { dir.deleteRecursively() }

    @Test fun aKeyIsGeneratedOnlyWhenTheAliasIsAbsent() {
        val ks = FakeAesKeyStore()
        assertNull(loadOrCreateAesKey(ks, "a", create = false))
        assertEquals(0, ks.generated)
        val k = loadOrCreateAesKey(ks, "a", create = true)
        assertNotNull(k)
        assertEquals(k, loadOrCreateAesKey(ks, "a", create = true))
        assertEquals(1, ks.generated)

        for (f in transient) {
            ks.fail = f
            for (create in listOf(true, false)) {
                try { loadOrCreateAesKey(ks, "a", create); fail("must throw") } catch (_: OlmKeyUnavailableException) {}
            }
        }
        ks.fail = null
        ks.entryReturnsNull = true
        try { loadOrCreateAesKey(ks, "a", create = true); fail("listed alias, no entry: must throw") } catch (_: OlmKeyUnavailableException) {}
        assertEquals("the key was never replaced", 1, ks.generated)
        assertEquals(k, ks.keys["a"])
    }

    /** End to end: bond's state sits behind a Keystore that fails when a message arrives. */
    @Test fun picklesAndTheSessionSurviveATransientKeystoreFailure() {
        HostLib.assume()
        val ks = FakeAesKeyStore()
        val store = FileOlmStore(dir, KeystoreStateCipher(keys = ks))
        val (bloom, bond, relay) = Triple(Phone(OlmRole.BLOOM, k = K_TEST), Phone(OlmRole.BOND, k = K_TEST), Relay())
        bond.channel = OlmChannel(bond.pairingId, OlmRole.BOND, store, bond.outer, now = { 1_000 })
        bloom.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        bond.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        relay.settle(bloom, bond)
        relay.deliver(bond)
        relay.sendText(bond, "hi")
        assertEquals(listOf("hi"), texts(relay.deliver(bloom)))

        val sid = bond.channel.record.sid
        assertNotNull(sid)
        val ik = bond.channel.identityKey
        val recordFile = store.fileFor(bond.pairingId)
        val keyFile = File(dir, "pickle.key")
        val recordBytes = recordFile.readBytes()
        val keyBytes = keyFile.readBytes()
        val generated = ks.generated
        relay.sendText(bloom, "while the keystore is down")

        val failures = transient.map { f -> { ks.fail = f; ks.entryReturnsNull = false } } +
            listOf({ ks.fail = null; ks.entryReturnsNull = true })
        for (failNow in failures) {
            failNow()
            try {
                OlmChannel(bond.pairingId, OlmRole.BOND, store, bond.outer)
                fail("must not open (nor start a new identity)")
            } catch (_: OlmKeyUnavailableException) {}
            try { store.load(bond.pairingId); fail("must throw") } catch (_: OlmKeyUnavailableException) {}
            assertEquals(generated, ks.generated)
            assertArrayEquals("the record was not rewritten", recordBytes, recordFile.readBytes())
            assertArrayEquals("the pickle key was not replaced", keyBytes, keyFile.readBytes())
        }

        ks.fail = null
        ks.entryReturnsNull = false
        bond.channel = OlmChannel(bond.pairingId, OlmRole.BOND, store, bond.outer)
        assertArrayEquals(ik, bond.channel.identityKey)
        assertEquals(sid, bond.channel.record.sid)
        assertEquals(listOf("while the keystore is down"), texts(relay.deliver(bond)))
    }

    /** Real corruption (a pickle key nothing can open) resets through the protocol, never sticks. */
    @Test fun aPickleKeyThatCanNeverOpenStartsANewIdentity() {
        HostLib.assume()
        val store = FileOlmStore(dir, SoftwareStateCipher(ByteArray(32) { 1 }))
        val c1 = OlmChannel("p", OlmRole.BOND, store, FakeOuter(K_TEST))
        val ik1 = c1.identityKey
        File(dir, "pickle.key").writeBytes(ByteArray(60) { 7 })
        val c2 = OlmChannel("p", OlmRole.BOND, store, FakeOuter(K_TEST))
        assertFalse(ik1.contentEquals(c2.identityKey))
        assertTrue(c2.record.olmOnly)
    }
}
