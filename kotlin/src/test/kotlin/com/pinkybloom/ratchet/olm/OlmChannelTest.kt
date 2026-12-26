// SPDX-License-Identifier: Apache-2.0
package com.pinkybloom.ratchet.olm

import com.pinkybloom.ratchet.ffi.RatchetAccount
import java.nio.file.Files
import java.util.Collections
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** Same scenarios as Swift OlmChannelTests. */
class OlmChannelTest {
    @Before fun host() = HostLib.assume()

    private fun outerOpen(p: Phone, row: OlmSealedRow): ByteArray =
        (p.outer.open(row.type, row.ciphertext) as OlmOuterOpened.Opened).bytes

    @Test fun setupThenEveryMessageThroughOlm() {
        val (bloom, bond, relay) = pairedCouple()
        assertEquals(OlmStatus.ON, bloom.channel.status)
        assertEquals(OlmStatus.ON, bond.channel.status)
        assertEquals(bloom.channel.record.sid, bond.channel.record.sid)
        for (i in 0 until 20) {
            relay.sendText(bloom, "to him $i")
            relay.sendText(bond, "to her $i")
        }
        for (row in relay.toBond + relay.toBloom) assertTrue(OlmWire.isFrame(outerOpen(bloom, row)))
        assertEquals((0 until 20).map { "to him $it" }, texts(relay.deliver(bond)))
        assertEquals((0 until 20).map { "to her $it" }, texts(relay.deliver(bloom)))
    }

    @Test fun everyOlmTypeRoundTripsAndOuterOnlyTypesStayOuter() {
        val (bloom, bond, relay) = pairedCouple()
        val olm = listOf("chat", "media_chat", "app_event", "app_event_ephemeral", "snapshot")
        for (t in olm) relay.send(bloom, t, "{\"t\":\"$t\"}".toByteArray())
        for (t in listOf("ack", "read_receipt", "chat_delete", "call_signal")) relay.send(bloom, t, "x-$t".toByteArray())
        relay.toBond.forEachIndexed { i, row -> assertEquals(row.type, i < 5, OlmWire.isFrame(outerOpen(bond, row))) }
        assertEquals(9, texts(relay.deliver(bond)).size)
    }

    @Test fun nothingUntilThePartnerAdvertisesOlm() {
        val bloom = Phone(OlmRole.BLOOM, k = K_TEST)
        val bond = Phone(OlmRole.BOND, k = K_TEST)
        val relay = Relay()
        assertTrue(bloom.channel.takeControl().isEmpty())
        assertTrue(bond.channel.takeControl().isEmpty())
        assertEquals(OlmStatus.OFF, bloom.channel.status)
        relay.sendText(bloom, "plain")
        assertFalse(OlmWire.isFrame(outerOpen(bond, relay.toBond[0])))
        assertEquals(listOf("plain"), texts(relay.deliver(bond)))
    }

    /** Found in a two-phone test: both announcements refused by the server (clock days off), never re-sent. */
    @Test fun aLostAnnouncementGoesAgainAfterTheRetryInterval() {
        val bloom = Phone(OlmRole.BLOOM, k = K_TEST)
        val bond = Phone(OlmRole.BOND, k = K_TEST)
        val relay = Relay()
        bloom.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        bond.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        assertEquals(listOf(OlmWire.KEYS_KIND), bloom.channel.takeControl().map { it.kind }) // lost
        assertEquals(listOf(OlmWire.KEYS_KIND), bond.channel.takeControl().map { it.kind })  // lost
        assertTrue("not again straight away", bloom.channel.takeControl().isEmpty())
        bloom.clock += OlmChannel.AWAIT_RETRY_MS + 1; bloom.restart()
        bond.clock += OlmChannel.AWAIT_RETRY_MS + 1; bond.restart()
        relay.settle(bloom, bond)
        relay.sendText(bond, "hi"); relay.sendText(bloom, "hello")
        assertEquals(listOf("hi"), texts(relay.deliver(bloom)))
        assertEquals(listOf("hello"), texts(relay.deliver(bond)))
        assertEquals(OlmStatus.ON, bloom.channel.status)
        assertEquals(OlmStatus.ON, bond.channel.status)
        bloom.clock += 10 * OlmChannel.AWAIT_RETRY_MS; bloom.restart()
        assertTrue(bloom.channel.takeControl().isEmpty())
    }

    @Test fun bondContentWaitsForTheSessionInsteadOfGoingOuterOnly() {
        val bloom = Phone(OlmRole.BLOOM, k = K_TEST)
        val bond = Phone(OlmRole.BOND, k = K_TEST)
        val relay = Relay()
        bloom.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        bond.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        relay.flushControl(bloom)
        relay.deliver(bond)
        assertEquals(OlmSealResult.NotNow, relay.sendText(bond, "early"))
        relay.settle(bloom, bond)
        assertTrue(relay.sendText(bond, "early") is OlmSealResult.Sealed)
        assertEquals(listOf("early"), texts(relay.deliver(bloom)))
    }

    @Test fun outOfOrderAcrossBatchesAndLostMessages() {
        val (bloom, bond, relay) = pairedCouple()
        for (i in 0 until 30) relay.sendText(bloom, "m$i")
        val lost = setOf(3, 11, 12, 25)
        val rows = relay.take(bond).filterIndexed { i, _ -> i !in lost }
        val got = mutableListOf<String>()
        rows.reversed().chunked(7).forEach { chunk -> got += texts(bond.channel.openSealed(chunk)) }
        assertEquals((0 until 30).filter { it !in lost }.map { "m$it" }.toSet(), got.toSet())
        relay.sendText(bond, "after")
        assertEquals(listOf("after"), texts(relay.deliver(bloom)))
    }

    @Test fun redeliveryIsADuplicateNotABrokenSession() {
        val (bloom, bond, relay) = pairedCouple()
        relay.sendText(bloom, "once")
        val rows = relay.take(bond)
        assertEquals(listOf("once"), texts(bond.channel.openSealed(rows)))
        val again = rows.map { OlmSealedRow(it.id + "-again", it.type, it.ciphertext, it.at) }
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Duplicate), bond.channel.openSealed(again))
        bond.channel.delivered(rows.map { it.id })
        bond.restart()
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Duplicate), bond.channel.openSealed(rows))
        assertFalse(bond.channel.record.oweReset)
        assertEquals(OlmStatus.ON, bond.channel.status)
    }

    @Test fun undeliveredRowOpensAgainAfterARestart() {
        val (bloom, bond, relay) = pairedCouple()
        relay.sendText(bloom, "keep me")
        val rows = relay.take(bond)
        assertEquals(listOf("keep me"), texts(bond.channel.openSealed(rows)))
        bond.restart()
        assertEquals(listOf("keep me"), texts(bond.channel.openSealed(rows)))
        val frame = outerOpen(bond, rows[0])
        assertEquals(OlmPeek.Result.Generic, OlmPeek.open(bond.store, "pair-1", "chat", frame))
        val r = OlmPeek.open(bond.store, "pair-1", "chat", frame, rowId = rows[0].id)
        assertArrayEquals("keep me".toByteArray(), (r as OlmPeek.Result.Content).plaintext)
        bond.channel.delivered(rows.map { it.id })
        assertTrue(bond.channel.record.held.isEmpty())
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Duplicate), bond.channel.openSealed(rows))
    }

    @Test fun rowsWithoutAnIdAreNeverHeld() {
        val (bloom, bond, relay) = pairedCouple()
        relay.sendText(bloom, "first")
        relay.sendText(bloom, "second")
        val rows = relay.take(bond).map { OlmSealedRow("", it.type, it.ciphertext, it.at) }
        assertEquals(listOf("first"), texts(bond.channel.openSealed(rows.take(1))))
        assertTrue(bond.channel.record.held.isEmpty())
        // A second id-less row opens as itself, never as the first one's held copy.
        assertEquals(listOf("second"), texts(bond.channel.openSealed(rows.drop(1))))
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Duplicate), bond.channel.openSealed(rows.take(1)))
    }

    @Test fun heldCopiesAreBounded() {
        val (bloom, bond, relay) = pairedCouple()
        repeat(OlmChannel.HELD_LIMIT + 10) { relay.sendText(bloom, "h$it") }
        bond.channel.openSealed(relay.take(bond))
        val held = bond.channel.record.held
        assertEquals(OlmChannel.HELD_LIMIT, held.size)
        assertEquals("h${OlmChannel.HELD_LIMIT + 9}", String(java.util.Base64.getDecoder().decode(held.last().d)))
    }

    @Test fun restoredPhoneNeverSealsOuterOnly() {
        val store = MemoryOlmStore()
        val outer = FakeOuter(K_TEST)
        val c = OlmChannel("p-restore", OlmRole.BLOOM, store, outer, restored = true)
        assertTrue(c.record.olmOnly)
        assertTrue(OlmChannel.usesOlm("p-restore", store))
        assertEquals(OlmSealResult.NotNow, c.seal("chat", "hi".toByteArray()))
        val fresh = MemoryOlmStore()
        OlmChannel("p2", OlmRole.BOND, fresh, outer)
        assertFalse(OlmChannel.usesOlm("p2", fresh))
        OlmChannel("p2", OlmRole.BOND, fresh, outer, restored = true)
        assertTrue(OlmChannel.usesOlm("p2", fresh))
    }

    @Test fun seedRestoredMakesARecordThatNeverSealsOuterOnly() {
        val store = MemoryOlmStore()
        assertFalse(OlmChannel.usesOlm("p-seed", store))
        assertTrue(OlmChannel.seedRestored("p-seed", OlmRole.BOND, store))
        assertTrue(OlmChannel.usesOlm("p-seed", store))
        val c = OlmChannel("p-seed", OlmRole.BOND, store, FakeOuter(K_TEST))
        assertTrue(c.record.olmOnly)
        assertEquals(OlmSealResult.NotNow, c.seal("chat", "hi".toByteArray()))
    }

    @Test fun outerOnlyContentRefusedOnceThePartnerUsedOlm() {
        val (bloom, bond, relay) = pairedCouple()
        relay.post(bond, "chat", bond.outer.seal("chat", "{\"text\":\"forged\"}".toByteArray())!!)
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Refused(OlmRefusal.DOWNGRADE)), relay.deliver(bloom))
        assertEquals(1, bloom.channel.refusedCount)
        for (t in listOf("media_chat", "snapshot", "app_event_ephemeral")) {
            relay.post(bond, t, bond.outer.seal(t, "{}".toByteArray())!!)
        }
        relay.post(bond, "app_event", bond.outer.seal("app_event", OlmWire.appEventJson("reaction", emptyMap(), "x", 1.0))!!)
        assertEquals(List(4) { OlmOpenResult.Refused(OlmRefusal.DOWNGRADE) }, relay.deliver(bloom))
        relay.post(bond, "app_event",
            bond.outer.seal("app_event", OlmWire.appEventJson("psk_confirm", mapOf("v" to "1"), "y", 1.0))!!)
        assertTrue(relay.deliver(bloom).single() is OlmOpenResult.Content)
        // So does call frame encryption's statement: the relay must see the K2 it opened under to pin.
        relay.post(bond, "app_event",
            bond.outer.seal("app_event", OlmWire.appEventJson("call_frames", mapOf("v" to "1"), "z", 1.0))!!)
        assertTrue(relay.deliver(bloom).single() is OlmOpenResult.Content)
    }

    @Test fun theLockIsJudgedFromTheStartOfTheBatch() {
        val bloom = Phone(OlmRole.BLOOM, k = K_TEST)
        val bond = Phone(OlmRole.BOND, k = K_TEST)
        val relay = Relay()
        bloom.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        relay.sendText(bond, "last plain")
        bond.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        relay.flushControl(bond)
        relay.flushControl(bloom)
        relay.deliver(bond)
        assertEquals(listOf("last plain"), texts(relay.deliver(bloom)))
        relay.settle(bloom, bond)
        relay.sendText(bond, "first olm")
        assertEquals(listOf("first olm"), texts(relay.deliver(bloom)))
        assertTrue(bloom.channel.record.lock)
    }

    private fun loseSession(p: Phone) {
        val r = p.channel.record
        r.session = null; r.sid = null; r.prev = null; r.prevSid = null
        p.store.save(r)
        p.restart()
    }

    @Test fun aSenderWithASessionNeverSealsOuterOnlyAgain() {
        val (bloom, bond, relay) = pairedCouple()
        loseSession(bond)
        assertEquals(OlmStatus.REPAIRING, bond.channel.status)
        assertEquals(OlmSealResult.NotNow, relay.sendText(bond, "waits"))
        assertTrue(relay.toBloom.isEmpty())
        relay.settle(bloom, bond)
        assertEquals(OlmStatus.ON, bond.channel.status)
        assertNotNull(bloom.channel.record.sid)
        assertEquals(bloom.channel.record.sid, bond.channel.record.sid)
        assertTrue(relay.sendText(bond, "back") is OlmSealResult.Sealed)
        assertEquals(listOf("back"), texts(relay.deliver(bloom)))
        assertEquals(0, bloom.channel.refusedCount)
    }

    @Test fun unknownSessionStartsRepairOnceNotPerMessage() {
        val (bloom, bond, relay) = pairedCouple()
        loseSession(bond)
        for (i in 0 until 5) relay.sendText(bloom, "lost $i")
        assertEquals(List(5) { OlmOpenResult.Failed(OlmFailure.UNKNOWN_SESSION) }, relay.deliver(bond))
        val control = bond.channel.takeControl()
        assertEquals(1, control.count { it.kind == OlmWire.KEYS_KIND && it.extra["reset"] == "1" })
        assertTrue(bond.channel.takeControl().isEmpty())
    }

    @Test fun reinstallIsVerifiedAndShownOnceAsANotice() {
        val (bloom, bond, relay) = pairedCouple()
        relay.sendText(bloom, "sent before he reinstalled")
        val inFlight = relay.take(bond)
        bond.reinstall(9_000)
        bond.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        relay.settle(bloom, bond)
        assertEquals(listOf(OlmNotice.PARTNER_CHANGED), bloom.channel.takeNotices())
        assertEquals(emptyList<OlmNotice>(), bloom.channel.takeNotices())
        assertEquals(emptyList<OlmNotice>(), bond.channel.takeNotices())
        assertFalse(bond.channel.openSealed(inFlight).first() is OlmOpenResult.Content)
        relay.sendText(bloom, "after")
        relay.sendText(bond, "me too")
        assertEquals(listOf("after"), texts(relay.deliver(bond)))
        assertEquals(listOf("me too"), texts(relay.deliver(bloom)))
        assertEquals(OlmStatus.ON, bloom.channel.status)
    }

    @Test fun restoredBloomRepairsTheSessionToo() {
        val (bloom, bond, relay) = pairedCouple()
        bloom.reinstall(9_000)
        bloom.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        relay.settle(bloom, bond)
        assertEquals(listOf(OlmNotice.PARTNER_CHANGED), bond.channel.takeNotices())
        relay.sendText(bond, "welcome back")
        assertEquals(listOf("welcome back"), texts(relay.deliver(bloom)))
        relay.sendText(bloom, "thanks")
        assertEquals(listOf("thanks"), texts(relay.deliver(bond)))
    }

    private fun keysEvent(keys: OlmKeys) = OlmControl(OlmWire.KEYS_KIND, keys.extra).json()

    @Test fun announcementWithAWrongMacIsRefused() {
        val (bloom, bond, relay) = pairedCouple()
        val before = bloom.channel.record.partner
        val evil = RatchetAccount()
        val ids = evil.identityKeys()
        val fk = evil.generateFallbackKey()
        val forged = OlmKeys.signed(99_999, ids.curve25519, ids.ed25519, fk, OlmTier.K, false, true,
            "pair-1", "bond", ByteArray(32) { 1 })
        relay.send(bond, "app_event", keysEvent(forged))
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Refused(OlmRefusal.BAD_KEYS)), relay.deliver(bloom))
        assertEquals(before, bloom.channel.record.partner)
        assertTrue(bloom.channel.takeNotices().isEmpty())
        val reflected = OlmKeys.signed(99_999, ids.curve25519, ids.ed25519, fk, OlmTier.K, false, false,
            "pair-1", "bloom", K_TEST)
        relay.send(bond, "app_event", keysEvent(reflected))
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Refused(OlmRefusal.BAD_KEYS)), relay.deliver(bloom))
        val tampered = OlmKeys.signed(99_999, ids.curve25519, ids.ed25519, fk, OlmTier.K, false, false,
            "pair-1", "bond", K_TEST).extra.toMutableMap()
        tampered["fk"] = OlmWire.b64(ByteArray(32) { 5 })
        relay.send(bond, "app_event", OlmControl(OlmWire.KEYS_KIND, tampered).json())
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Refused(OlmRefusal.BAD_KEYS)), relay.deliver(bloom))
    }

    @Test fun anOlderIdentityIsAReplayAndRefused() {
        val (bloom, bond, relay) = pairedCouple()
        val oldGen = bond.channel.record.gen
        val oldAccount = RatchetAccount.fromPickle(bond.channel.record.account, bond.store.pickleKey())
        bond.reinstall(9_000)
        bond.channel.partnerCapabilities(setOf(OlmWire.CAPABILITY))
        relay.settle(bloom, bond)
        bloom.channel.takeNotices()
        val ids = oldAccount.identityKeys()
        val replay = OlmKeys.signed(oldGen, ids.curve25519, ids.ed25519, ByteArray(32) { 9 }, OlmTier.K, false, false,
            "pair-1", "bond", K_TEST)
        relay.send(bond, "app_event", keysEvent(replay))
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Refused(OlmRefusal.BAD_KEYS)), relay.deliver(bloom))
        assertTrue(bloom.channel.takeNotices().isEmpty())
    }

    @Test fun aPreKeyFromAnotherIdentityIsRefused() {
        val (_, bond, _) = pairedCouple()
        val mallory = RatchetAccount()
        val s = mallory.createOutboundSession(bond.channel.identityKey, OlmWire.canonicalBase64(bond.channel.record.fk)!!)
        val ct = s.encrypt(OlmWire.inner("chat", "hi".toByteArray()))
        val frame = OlmWire.encodeFrame(OlmWire.Frame(ct.messageType.toInt(), s.sessionId(), ct.body))
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Refused(OlmRefusal.IDENTITY_MISMATCH)),
            bond.channel.open(listOf(OlmRow("m", "chat", frame, 1.0))))
    }

    @Test fun onTheInPersonKeyIdentitiesAreReboundUnderK2AndKIsRefused() {
        val (bloom, bond, relay) = pairedCouple(K2_TEST)
        assertEquals(OlmTier.K, bloom.channel.record.partner?.tier)
        val sid = bloom.channel.record.sid
        bloom.outer.on = true
        bond.outer.on = true
        relay.settle(bloom, bond)
        assertEquals(OlmTier.K2, bloom.channel.record.partner?.tier)
        assertEquals(OlmTier.K2, bond.channel.record.partner?.tier)
        assertEquals(sid, bloom.channel.record.sid)
        assertTrue(bloom.channel.takeNotices().isEmpty())
        val evil = RatchetAccount()
        val ids = evil.identityKeys()
        val forged = OlmKeys.signed(99_999, ids.curve25519, ids.ed25519, evil.generateFallbackKey(), OlmTier.K,
            false, true, "pair-1", "bond", K_TEST)
        relay.send(bond, "app_event", keysEvent(forged))
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Refused(OlmRefusal.BAD_KEYS)), relay.deliver(bloom))
    }

    @Test fun aRowRelabelledToAnotherTypeIsRefused() {
        val (bloom, bond, relay) = pairedCouple()
        relay.sendText(bloom, "a chat")
        val frame = outerOpen(bond, relay.take(bond)[0])
        assertEquals(listOf<OlmOpenResult>(OlmOpenResult.Refused(OlmRefusal.TYPE_MISMATCH)),
            bond.channel.open(listOf(OlmRow("x", "snapshot", frame, 1.0))))
    }

    @Test fun nothingIsSentThatWasNotPersisted() {
        val (bloom, bond, relay) = pairedCouple()
        bloom.store.failWrites = true
        assertEquals(OlmSealResult.Failed, relay.sendText(bloom, "unsaved"))
        assertTrue(relay.toBond.isEmpty())
        bloom.store.failWrites = false
        bloom.restart()
        relay.sendText(bloom, "saved")
        assertEquals(listOf("saved"), texts(relay.deliver(bond)))
        relay.sendText(bloom, "next")
        assertEquals(listOf("next"), texts(relay.deliver(bond)))
    }

    @Test fun statePersistsAcrossRestarts() {
        val (bloom, bond, relay) = pairedCouple()
        for (i in 0 until 3) relay.sendText(bloom, "$i")
        bloom.restart()
        bond.restart()
        relay.sendText(bloom, "3")
        assertEquals(listOf("0", "1", "2", "3"), texts(relay.deliver(bond)))
        assertEquals(OlmStatus.ON, bond.channel.status)
    }

    @Test fun anUnreadableRecordStartsANewIdentityButStaysOnOlm() {
        val dir = Files.createTempDirectory("olm-corrupt").toFile()
        try {
            val store = FileOlmStore(dir, SoftwareStateCipher(ByteArray(32) { 3 }))
            val c1 = OlmChannel("p", OlmRole.BOND, store, FakeOuter(K_TEST))
            val ik1 = c1.identityKey
            store.fileFor("p").writeBytes("garbage".toByteArray())
            val c2 = OlmChannel("p", OlmRole.BOND, store, FakeOuter(K_TEST))
            assertFalse(ik1.contentEquals(c2.identityKey))
            assertTrue(c2.record.olmOnly)
            assertEquals(OlmSealResult.NotNow, c2.seal("chat", "x".toByteArray()))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun peekOpensFromACopyAndNeverWrites() {
        val (bloom, bond, relay) = pairedCouple()
        relay.sendText(bloom, "for the lock screen")
        val row = relay.take(bond)[0]
        val frame = outerOpen(bond, row)
        val before = bond.store.raw("pair-1")
        val writes = bond.store.writes
        repeat(2) {
            val r = OlmPeek.open(bond.store, "pair-1", "chat", frame)
            assertArrayEquals("for the lock screen".toByteArray(), (r as OlmPeek.Result.Content).plaintext)
        }
        assertEquals(before, bond.store.raw("pair-1"))
        assertEquals(writes, bond.store.writes)
        assertEquals(listOf("for the lock screen"), texts(bond.channel.openSealed(listOf(row))))
    }

    @Test fun peekShowsGenericWhenOpeningWouldChangeStateOrAfterTheLock() {
        val (_, bond, _) = pairedCouple()
        assertEquals(OlmPeek.Result.Generic, OlmPeek.open(bond.store, "pair-1", "chat", "{\"text\":\"p\"}".toByteArray()))
        val frame = OlmWire.encodeFrame(OlmWire.Frame(0, "a-new-session", ByteArray(8) { 1 }))
        assertEquals(OlmPeek.Result.Generic, OlmPeek.open(bond.store, "pair-1", "chat", frame))
        val fresh = MemoryOlmStore()
        assertTrue(OlmPeek.open(fresh, "pair-1", "chat", "hi".toByteArray()) is OlmPeek.Result.Content)
    }

    @Test fun concurrentSendsFromManyThreadsStayConsistent() {
        val (bloom, bond, relay) = pairedCouple()
        val sealed = Collections.synchronizedList(mutableListOf<Pair<Int, String>>())
        val pool = Executors.newFixedThreadPool(8)
        for (i in 0 until 64) pool.execute {
            (bloom.channel.seal("chat", "c$i".toByteArray()) as? OlmSealResult.Sealed)?.let { sealed.add(i to it.ciphertext) }
        }
        pool.shutdown()
        assertTrue(pool.awaitTermination(30, TimeUnit.SECONDS))
        assertEquals(64, sealed.size)
        synchronized(sealed) {
            for ((i, s) in sealed) { relay.at += 1; relay.toBond.add(OlmSealedRow("c$i", "chat", s, relay.at)) }
        }
        assertEquals((0 until 64).map { "c$it" }.toSet(), texts(relay.deliver(bond)).toSet())
        assertNotEquals(0, bond.channel.record.seen.size)
    }
}
