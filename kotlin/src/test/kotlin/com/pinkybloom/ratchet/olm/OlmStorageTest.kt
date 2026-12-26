// SPDX-License-Identifier: Apache-2.0
package com.pinkybloom.ratchet.olm

import java.io.File
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/** Olm state never leaves the phone: not in Auto Backup, device transfer, the chat backup or KeyBundle. */
class OlmStorageTest {
    private lateinit var dir: File

    @Before fun setUp() {
        HostLib.assume()
        dir = Files.createTempDirectory("olm-store").toFile()
    }

    @After fun tearDown() { if (::dir.isInitialized) dir.deleteRecursively() }

    @Test fun fileStoreIsSealedAndUnreadableWithAnotherKey() {
        val store = FileOlmStore(dir, SoftwareStateCipher(ByteArray(32) { 1 }))
        val c = OlmChannel("pairing-xyz", OlmRole.BLOOM, store, FakeOuter(K_TEST))
        c.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        val f = store.fileFor("pairing-xyz")
        assertFalse(f.name.contains("pairing-xyz"))
        val bytes = String(f.readBytes(), Charsets.ISO_8859_1)
        for (needle in listOf("pairing-xyz", c.record.account, "olmOnly", "advertised", c.record.fk)) {
            assertFalse(needle, bytes.contains(needle))
        }
        assertEquals(c.record, store.load("pairing-xyz"))
        val other = FileOlmStore(dir, SoftwareStateCipher(ByteArray(32) { 2 }))
        try { other.load("pairing-xyz"); fail("another device's key must not open it") } catch (_: OlmStoreException) {}
        // The pickle key file is sealed too.
        assertFalse(File(dir, "pickle.key").readBytes().contentEquals(store.pickleKey()))
    }

    @Test fun forgetAllRemovesEveryPairingsRecordAndKeepsTheKey() {
        val store = FileOlmStore(dir, SoftwareStateCipher(ByteArray(32) { 1 }))
        val outer = FakeOuter(K_TEST)
        OlmChannel("pair-a", OlmRole.BLOOM, store, outer)
        OlmChannel("pair-b", OlmRole.BLOOM, store, outer)
        val key = store.pickleKey()
        assertNotNull(store.load("pair-a"))
        assertNotNull(store.load("pair-b"))
        OlmChannel.forgetAll(store)
        assertNull(store.load("pair-a"))
        assertNull(store.load("pair-b"))
        assertTrue(dir.listFiles { f -> f.name.startsWith("olm-") }.isNullOrEmpty())
        assertArrayEquals(key, store.pickleKey())
        val mem = MemoryOlmStore()
        OlmChannel("pair-a", OlmRole.BOND, mem, outer)
        OlmChannel.forgetAll(mem)
        assertNull(mem.load("pair-a"))
    }

    /** Found in a two-phone test: the record was back on disk right after "Disconnect". A closed channel never writes. */
    @Test fun aClosedChannelNeverWritesItsRecordAgain() {
        val store = FileOlmStore(dir, SoftwareStateCipher(ByteArray(32) { 1 }))
        val c = OlmChannel("pair-a", OlmRole.BLOOM, store, FakeOuter(K_TEST))
        c.close()
        OlmChannel.forgetAll(store)
        c.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        c.takeControl()
        c.seal("chat", "x".toByteArray())
        assertNull(store.load("pair-a"))
        assertTrue(dir.listFiles { f -> f.name.startsWith("olm-") }.isNullOrEmpty())
    }

    @Test fun aRecordMovedToAnotherPairingDoesNotOpen() {
        val store = FileOlmStore(dir, SoftwareStateCipher(ByteArray(32) { 1 }))
        OlmChannel("a", OlmRole.BOND, store, FakeOuter(K_TEST))
        store.fileFor("a").copyTo(store.fileFor("b"))
        try { store.load("b"); fail() } catch (_: OlmStoreException) {}
    }
}
