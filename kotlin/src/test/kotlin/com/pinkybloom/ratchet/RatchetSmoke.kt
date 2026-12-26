// SPDX-License-Identifier: Apache-2.0
package com.pinkybloom.ratchet

import com.pinkybloom.ratchet.ffi.OlmCiphertext
import com.pinkybloom.ratchet.ffi.RatchetAccount
import com.pinkybloom.ratchet.ffi.RatchetException
import com.pinkybloom.ratchet.ffi.RatchetSession
import com.pinkybloom.ratchet.ffi.vodozemacVersion
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail

/**
 * Cross-platform smoke test: the same handshake + exchange as
 * swift's PinkyRatchetTests and the Rust tests. Run on the JVM
 * (host library) and on a device/emulator (the cargo-ndk .so).
 */
object RatchetSmoke {
    private val key = ByteArray(32) { 7 }

    fun handshakeAndExchange() {
        assertEquals("0.12.0", vodozemacVersion())
        val alice = RatchetAccount()
        val bob = RatchetAccount()
        val bobIds = bob.identityKeys()
        assertEquals(32, bobIds.curve25519.size)
        assertEquals(32, bobIds.ed25519.size)
        val fallback = bob.generateFallbackKey()
        bob.markKeysAsPublished()

        val a = alice.createOutboundSession(bobIds.curve25519, fallback)
        val first = a.encrypt("hello bob".toByteArray())
        assertEquals(0.toUByte(), first.messageType)

        val inbound = bob.createInboundSession(alice.identityKeys().curve25519, first)
        assertEquals("hello bob", String(inbound.plaintext))
        val b = inbound.session
        assertEquals(a.sessionId(), b.sessionId())

        for (i in 0 until 50) {
            val toBob = a.encrypt("a$i".toByteArray())
            assertEquals("a$i", String(b.decrypt(toBob)))
            val toAlice = b.encrypt("b$i".toByteArray())
            assertEquals(1.toUByte(), toAlice.messageType)
            assertEquals("b$i", String(a.decrypt(toAlice)))
        }

        // Tampered message: typed error, state unchanged, genuine one still opens.
        val msg = a.encrypt("real".toByteArray())
        val body = msg.body.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        val before = b.pickle(key)
        try {
            b.decrypt(OlmCiphertext(msg.messageType, body))
            fail("tampered message accepted")
        } catch (e: RatchetException.DecryptionFailed) {
            // expected
        }
        assertEquals(before, b.pickle(key))
        assertEquals("real", String(b.decrypt(msg)))

        // Pickle roundtrip.
        val b2 = RatchetSession.fromPickle(b.pickle(key), key)
        val alice2 = RatchetAccount.fromPickle(alice.pickle(key), key)
        assertArrayEquals(alice.identityKeys().curve25519, alice2.identityKeys().curve25519)
        assertEquals("after restore", String(b2.decrypt(a.encrypt("after restore".toByteArray()))))

        listOf(a, b, b2, inbound.session).forEach { it.close() }
        listOf(alice, bob, alice2).forEach { it.close() }
    }

    fun lowOrderKeyRejected() {
        val alice = RatchetAccount()
        val bob = RatchetAccount()
        val fallback = bob.generateFallbackKey()
        try {
            alice.createOutboundSession(ByteArray(32), fallback)
            fail("all-zero partner key accepted")
        } catch (e: RatchetException.NonContributoryKey) {
            // expected
        }
        try {
            alice.createOutboundSession(ByteArray(31), fallback)
            fail("short key accepted")
        } catch (e: RatchetException.InvalidKey) {
            assertTrue(e.message!!.isNotEmpty())
        }
    }
}
