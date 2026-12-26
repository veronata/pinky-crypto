// SPDX-License-Identifier: Apache-2.0
package com.pinkybloom.ratchet.olm

import java.io.File
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue

/** JVM tests need the host build of the Rust crate (../rust); skipped (not failed) without it. */
object HostLib {
    fun assume() {
        val dir = File(System.getProperty("pinkyRatchet.hostLibDir") ?: "")
        assumeTrue("host libpinky_ratchet not built: run rust/build-host.sh",
            listOf("libpinky_ratchet.dylib", "libpinky_ratchet.so").any { File(dir, it).exists() })
    }

    /** The shared vectors (../vectors). */
    val vectors: File get() = File(System.getProperty("pinky.vectors") ?: "../vectors")
}

/** Seals as "o|type|base64" (see Swift FakeOuter). */
class FakeOuter(var k: ByteArray, var k2: ByteArray? = null) : OlmOuterSeal {
    @Volatile var on = false
    @Volatile var notNow = false

    override fun seal(type: String, plaintext: ByteArray): String? =
        if (notNow) null else "o|$type|${Base64.getEncoder().encodeToString(plaintext)}"

    override fun open(type: String, ciphertext: String): OlmOuterOpened {
        val p = ciphertext.split("|")
        if (p.size != 3 || p[0] != "o" || p[1] != type) return OlmOuterOpened.Failed
        return OlmOuterOpened.Opened(Base64.getDecoder().decode(p[2]))
    }

    override fun bindingKey(): OlmBindingKey? {
        val k2 = k2
        return if (on && k2 != null) OlmBindingKey(OlmTier.K2, k2) else OlmBindingKey(OlmTier.K, k)
    }

    override fun acceptedBindingKeys(): List<OlmBindingKey> {
        val k2 = k2
        if (on && k2 != null) return listOf(OlmBindingKey(OlmTier.K2, k2))
        return listOfNotNull(OlmBindingKey(OlmTier.K, k), k2?.let { OlmBindingKey(OlmTier.K2, it) })
    }
}

class Phone(val role: OlmRole, val pairingId: String = "pair-1", k: ByteArray, k2: ByteArray? = null,
            var clock: Long = 1_000) {
    var store = MemoryOlmStore()
    val outer = FakeOuter(k, k2)
    var channel = make()

    private fun make(): OlmChannel {
        val c = clock
        return OlmChannel(pairingId, role, store, outer, now = { c })
    }

    fun restart() { channel = make() }

    fun reinstall(newClock: Long) {
        store = MemoryOlmStore()
        clock = newClock
        restart()
    }
}

class Relay {
    var toBloom = mutableListOf<OlmSealedRow>()
    var toBond = mutableListOf<OlmSealedRow>()
    var at = 0.0
    var n = 0

    fun post(from: Phone, type: String, sealed: String) {
        at += 1; n += 1
        val row = OlmSealedRow("r$n", type, sealed, at)
        if (from.role == OlmRole.BLOOM) toBond.add(row) else toBloom.add(row)
    }

    fun send(from: Phone, type: String, plaintext: ByteArray): OlmSealResult {
        val r = from.channel.seal(type, plaintext)
        if (r is OlmSealResult.Sealed) post(from, type, r.ciphertext)
        return r
    }

    fun sendText(from: Phone, text: String) = send(from, "chat", text.toByteArray())

    fun flushControl(p: Phone) {
        for (c in p.channel.takeControl()) send(p, "app_event", c.json("e$n", 1.0))
    }

    fun take(p: Phone): List<OlmSealedRow> {
        val l = if (p.role == OlmRole.BLOOM) toBloom else toBond
        val out = l.toList()
        l.clear()
        return out
    }

    fun deliver(p: Phone): List<OlmOpenResult> = p.channel.openSealed(take(p))

    fun settle(a: Phone, b: Phone, rounds: Int = 8) {
        repeat(rounds) {
            flushControl(a); flushControl(b)
            if (toBloom.isEmpty() && toBond.isEmpty()) return
            deliver(a); deliver(b)
        }
    }
}

val K_TEST = ByteArray(32) { 0x4B }
val K2_TEST = ByteArray(32) { 0x32 }

fun texts(results: List<OlmOpenResult>): List<String> =
    results.filterIsInstance<OlmOpenResult.Content>().map { String(it.plaintext, Charsets.UTF_8) }

fun pairedCouple(k2: ByteArray? = null): Triple<Phone, Phone, Relay> {
    val bloom = Phone(OlmRole.BLOOM, k = K_TEST, k2 = k2)
    val bond = Phone(OlmRole.BOND, k = K_TEST, k2 = k2)
    val relay = Relay()
    bloom.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
    bond.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
    relay.settle(bloom, bond)
    assertEquals(emptyList<String>(), texts(relay.deliver(bond)))
    relay.sendText(bond, "hi")
    assertEquals(listOf("hi"), texts(relay.deliver(bloom)))
    return Triple(bloom, bond, relay)
}

fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }
fun String.unhex(): ByteArray = chunked(2).map { it.toInt(16).toByte() }.toByteArray()
