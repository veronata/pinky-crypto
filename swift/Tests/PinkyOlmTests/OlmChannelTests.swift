// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest
import PinkyRatchet
@testable import PinkyOlm

final class OlmChannelTests: XCTestCase {

    // MARK: Session setup

    func testSetupThenEveryMessageThroughOlm() throws {
        let (bloom, bond, relay) = try pairedCouple()
        XCTAssertEqual(bloom.channel.status, .on)
        XCTAssertEqual(bond.channel.status, .on)
        XCTAssertEqual(bloom.channel.record.sid, bond.channel.record.sid)
        XCTAssertTrue(bloom.channel.record.olmOnly && bond.channel.record.olmOnly)

        for i in 0..<20 {
            relay.sendText(bloom, "to him \(i)")
            relay.sendText(bond, "to her \(i)")
        }
        // On the wire every content row is an Olm frame inside the outer layer.
        for row in relay.toBond + relay.toBloom {
            guard case .opened(let d) = bloom.outer.open(type: row.type, ciphertext: row.ciphertext) else {
                return XCTFail("outer")
            }
            XCTAssertTrue(OlmWire.isFrame(d))
        }
        XCTAssertEqual(texts(relay.deliver(bond)), (0..<20).map { "to him \($0)" })
        XCTAssertEqual(texts(relay.deliver(bloom)), (0..<20).map { "to her \($0)" })
    }

    func testEveryOlmTypeRoundTripsAndOuterOnlyTypesStayOuter() throws {
        let (bloom, bond, relay) = try pairedCouple()
        for t in ["chat", "media_chat", "app_event", "app_event_ephemeral", "snapshot"] {
            relay.send(bloom, type: t, Data("{\"t\":\"\(t)\"}".utf8))
        }
        for t in ["ack", "read_receipt", "chat_delete", "call_signal"] {
            relay.send(bloom, type: t, Data("x-\(t)".utf8))
        }
        let rows = relay.toBond
        for (i, row) in rows.enumerated() {
            guard case .opened(let d) = bond.outer.open(type: row.type, ciphertext: row.ciphertext) else { return XCTFail() }
            XCTAssertEqual(OlmWire.isFrame(d), i < 5, row.type)
        }
        XCTAssertEqual(relay.deliver(bond).count, 9)
    }

    func testNothingUntilThePartnerAdvertisesOlm() throws {
        let bloom = try Phone(.bloom, k: kTest)
        let bond = try Phone(.bond, k: kTest)
        let relay = Relay()
        XCTAssertTrue(bloom.channel.takeControl().isEmpty)
        XCTAssertTrue(bond.channel.takeControl().isEmpty)
        XCTAssertEqual(bloom.channel.status, .off)
        // Pre-Olm: content goes outer-only both ways, and is accepted.
        relay.sendText(bloom, "plain")
        guard case .opened(let d) = bond.outer.open(type: "chat", ciphertext: relay.toBond[0].ciphertext) else { return XCTFail() }
        XCTAssertFalse(OlmWire.isFrame(d))
        XCTAssertEqual(texts(relay.deliver(bond)), ["plain"])
    }

    func testOnePhoneAdvertisingIsEnoughToStartOnceTheOtherAnswers() throws {
        let bloom = try Phone(.bloom, k: kTest)
        let bond = try Phone(.bond, k: kTest)
        let relay = Relay()
        // Only bond saw bloom's capability; bloom learns olm from bond's verified announcement.
        bond.channel.partnerCapabilities([OlmWire.capability])
        relay.settle(bloom, bond)
        relay.sendText(bloom, "x")
        XCTAssertEqual(texts(relay.deliver(bond)), ["x"])
        XCTAssertNotNil(bloom.channel.record.sid)
    }

    /// Found in a two-phone test: both announcements were refused by the server (an emulator clock three
    /// days off) and nothing ever sent them again, so the pair stayed outer-only for good.
    func testALostAnnouncementGoesAgainAfterTheRetryInterval() throws {
        let bloom = try Phone(.bloom, k: kTest)
        let bond = try Phone(.bond, k: kTest)
        let relay = Relay()
        bloom.channel.partnerCapabilities([OlmWire.capability])
        bond.channel.partnerCapabilities([OlmWire.capability])
        XCTAssertEqual(bloom.channel.takeControl().map(\.kind), [OlmWire.keysKind]) // lost
        XCTAssertEqual(bond.channel.takeControl().map(\.kind), [OlmWire.keysKind])  // lost
        XCTAssertTrue(bloom.channel.takeControl().isEmpty, "not again straight away")
        bloom.clock += OlmChannel.awaitRetryMs + 1; try bloom.restart()
        bond.clock += OlmChannel.awaitRetryMs + 1; try bond.restart()
        relay.settle(bloom, bond)
        XCTAssertNotNil(bloom.channel.record.sid)
        relay.sendText(bond, "hi"); relay.sendText(bloom, "hello")
        XCTAssertEqual(texts(relay.deliver(bloom)), ["hi"])
        XCTAssertEqual(texts(relay.deliver(bond)), ["hello"])
        XCTAssertEqual(bloom.channel.status, .on)
        XCTAssertEqual(bond.channel.status, .on)
        // Answered: no more announcements, however long it waits.
        bloom.clock += 10 * OlmChannel.awaitRetryMs; try bloom.restart()
        XCTAssertTrue(bloom.channel.takeControl().isEmpty)
    }

    func testBondContentWaitsForTheSessionInsteadOfGoingOuterOnly() throws {
        let bloom = try Phone(.bloom, k: kTest)
        let bond = try Phone(.bond, k: kTest)
        let relay = Relay()
        bloom.channel.partnerCapabilities([OlmWire.capability])
        bond.channel.partnerCapabilities([OlmWire.capability])
        relay.flushControl(bloom)
        relay.deliver(bond) // bond has bloom's keys now, no session yet
        XCTAssertEqual(relay.sendText(bond, "early"), .notNow)
        relay.settle(bloom, bond)
        if case .sealed = relay.sendText(bond, "early") {} else { XCTFail("sealed once the session is up") }
        XCTAssertEqual(texts(relay.deliver(bloom)), ["early"])
    }

    // MARK: Order, loss, duplicates

    func testOutOfOrderAcrossBatchesAndLostMessages() throws {
        let (bloom, bond, relay) = try pairedCouple()
        for i in 0..<30 { relay.sendText(bloom, "m\(i)") }
        var rows = relay.take(for: bond)
        let lost: Set<Int> = [3, 11, 12, 25]
        rows = rows.enumerated().filter { !lost.contains($0.offset) }.map(\.element)
        // Delivered newest batch first, each batch internally reversed (opened by `at` anyway).
        var got: [String] = []
        for chunk in stride(from: rows.count, to: 0, by: -7).map({ rows[max(0, $0 - 7)..<$0] }) {
            got += texts(bond.channel.open(sealed: Array(chunk.reversed())))
        }
        XCTAssertEqual(Set(got), Set((0..<30).filter { !lost.contains($0) }.map { "m\($0)" }))
        // And the ratchet keeps working both ways.
        relay.sendText(bond, "after")
        XCTAssertEqual(texts(relay.deliver(bloom)), ["after"])
    }

    func testRedeliveryIsADuplicateNotABrokenSession() throws {
        let (bloom, bond, relay) = try pairedCouple()
        relay.sendText(bloom, "once")
        let rows = relay.take(for: bond)
        XCTAssertEqual(texts(bond.channel.open(sealed: rows)), ["once"])
        // The same body under another row id (the sender's outbox sent it twice): a duplicate.
        let again = rows.map { OlmSealedRow(id: $0.id + "-again", type: $0.type, ciphertext: $0.ciphertext, at: $0.at) }
        XCTAssertEqual(bond.channel.open(sealed: again), [.duplicate])
        bond.channel.delivered(rowIds: rows.map(\.id))
        try bond.restart()
        XCTAssertEqual(bond.channel.open(sealed: rows), [.duplicate])
        XCTAssertFalse(bond.channel.record.oweReset)
        XCTAssertEqual(bond.channel.status, .on)
    }

    /// The app opened a row, then died before the content was stored (a push-woken app whose
    /// listener never attached): the relay delivers the same row again, and it opens again from the
    /// held copy even though its key is spent. Once the row is marked delivered the copy is gone.
    func testUndeliveredRowOpensAgainAfterARestart() throws {
        let (bloom, bond, relay) = try pairedCouple()
        relay.sendText(bloom, "keep me")
        let rows = relay.take(for: bond)
        XCTAssertEqual(texts(bond.channel.open(sealed: rows)), ["keep me"])
        try bond.restart()
        XCTAssertEqual(texts(bond.channel.open(sealed: rows)), ["keep me"])
        guard case .opened(let frame) = bond.outer.open(type: "chat", ciphertext: rows[0].ciphertext) else { return XCTFail() }
        // The extension cannot open it from the ratchet any more, but it can from the held copy.
        XCTAssertEqual(OlmPeek.open(reader: bond.store, pairingId: "pair-1", type: "chat", opened: frame), .generic)
        XCTAssertEqual(OlmPeek.open(reader: bond.store, pairingId: "pair-1", type: "chat", opened: frame, rowId: rows[0].id),
                       .content(Data("keep me".utf8)))
        bond.channel.delivered(rowIds: rows.map(\.id))
        XCTAssertNil(bond.channel.record.held)
        // A row with no id is never held, so two of them can never answer for each other.
        relay.sendText(bloom, "a")
        relay.sendText(bloom, "b")
        let anon = relay.take(for: bond).map { OlmSealedRow(id: "", type: $0.type, ciphertext: $0.ciphertext, at: $0.at) }
        XCTAssertEqual(texts(bond.channel.open(sealed: anon)), ["a", "b"])
        XCTAssertNil(bond.channel.record.held)
        XCTAssertEqual(bond.channel.open(sealed: rows), [.duplicate])
    }

    func testHeldCopiesAreBounded() throws {
        let (bloom, bond, relay) = try pairedCouple()
        for i in 0..<(OlmChannel.heldLimit + 10) { relay.sendText(bloom, "h\(i)") }
        _ = bond.channel.open(sealed: relay.take(for: bond))
        XCTAssertEqual(bond.channel.record.held?.count, OlmChannel.heldLimit)
        XCTAssertEqual(bond.channel.record.held?.last.flatMap { Data(base64Encoded: $0.d) }.map { String(decoding: $0, as: UTF8.self) },
                       "h\(OlmChannel.heldLimit + 9)")
    }

    // MARK: Restore

    func testRestoredPhoneNeverSealsOuterOnly() throws {
        let store = MemoryOlmStore()
        let outer = FakeOuter(k: kTest)
        let c = try OlmChannel(pairingId: "p-restore", role: .bloom, store: store, outer: outer, restored: true)
        XCTAssertTrue(c.record.olmOnly)
        XCTAssertTrue(OlmChannel.usesOlm(pairingId: "p-restore", reader: store))
        XCTAssertEqual(c.seal(type: "chat", plaintext: Data("hi".utf8)), .notNow)
        // A fresh pair with no Olm history reports false, and a restore over an existing record sets it.
        let fresh = MemoryOlmStore()
        _ = try OlmChannel(pairingId: "p2", role: .bond, store: fresh, outer: outer)
        XCTAssertFalse(OlmChannel.usesOlm(pairingId: "p2", reader: fresh))
        _ = try OlmChannel(pairingId: "p2", role: .bond, store: fresh, outer: outer, restored: true)
        XCTAssertTrue(OlmChannel.usesOlm(pairingId: "p2", reader: fresh))
        // The restore path seeds the record before any channel exists.
        let seeded = MemoryOlmStore()
        XCTAssertTrue(OlmChannel.seedRestored(pairingId: "p3", role: .bloom, store: seeded))
        XCTAssertTrue(OlmChannel.usesOlm(pairingId: "p3", reader: seeded))
        let later = try OlmChannel(pairingId: "p3", role: .bloom, store: seeded, outer: outer)
        XCTAssertEqual(later.seal(type: "chat", plaintext: Data("hi".utf8)), .notNow)
    }

    // MARK: Downgrade

    func testOuterOnlyContentRefusedOnceThePartnerUsedOlm() throws {
        let (bloom, bond, relay) = try pairedCouple()
        // Someone with the outer key (the server cannot; a K holder could) sends outer-only content.
        let forged = bond.outer.seal(type: "chat", plaintext: Data("{\"text\":\"forged\"}".utf8))!
        relay.post(from: bond, type: "chat", sealed: forged)
        XCTAssertEqual(relay.deliver(bloom), [.refused(.downgrade)])
        XCTAssertEqual(bloom.channel.refusedCount, 1)
        // Same for every Olm type, including app events of an ordinary kind and snapshots.
        for t in ["media_chat", "snapshot", "app_event_ephemeral"] {
            relay.post(from: bond, type: t, sealed: bond.outer.seal(type: t, plaintext: Data("{}".utf8))!)
        }
        relay.post(from: bond, type: "app_event",
                   sealed: bond.outer.seal(type: "app_event", plaintext: OlmWire.appEventJSON(
                       kind: "reaction", extra: [:], eventID: "x", timestamp: 1))!)
        XCTAssertEqual(relay.deliver(bloom), Array(repeating: .refused(.downgrade), count: 4))
        // psk_v2's confirmation and the layer's own announcements still pass outer-only.
        relay.post(from: bond, type: "app_event",
                   sealed: bond.outer.seal(type: "app_event", plaintext: OlmWire.appEventJSON(
                       kind: "psk_confirm", extra: ["v": "1"], eventID: "y", timestamp: 1))!)
        if case .content = relay.deliver(bloom).first {} else { XCTFail("psk_confirm must pass") }
        // So does call frame encryption's statement: the relay must see the K2 it opened under to pin.
        relay.post(from: bond, type: "app_event",
                   sealed: bond.outer.seal(type: "app_event", plaintext: OlmWire.appEventJSON(
                       kind: "call_frames", extra: ["v": "1"], eventID: "z", timestamp: 1))!)
        if case .content = relay.deliver(bloom).first {} else { XCTFail("call_frames must pass outer-only") }
    }

    func testTheLockIsJudgedFromTheStartOfTheBatch() throws {
        // The partner's last outer-only message and its first Olm message arrive in one batch.
        let bloom = try Phone(.bloom, k: kTest)
        let bond = try Phone(.bond, k: kTest)
        let relay = Relay()
        bloom.channel.partnerCapabilities([OlmWire.capability])
        relay.sendText(bond, "last plain")                // bond: pre-Olm
        bond.channel.partnerCapabilities([OlmWire.capability])
        relay.flushControl(bond)                           // bond's keys
        relay.flushControl(bloom)
        relay.deliver(bond)                                // bloom's keys → bond awaits
        let first = relay.deliver(bloom)                   // "last plain" + bond's keys
        XCTAssertEqual(texts(first), ["last plain"])
        relay.settle(bloom, bond)
        relay.sendText(bond, "first olm")
        XCTAssertEqual(texts(relay.deliver(bloom)), ["first olm"])
        XCTAssertTrue(bloom.channel.record.lock)
    }

    func testASenderWithASessionNeverSealsOuterOnlyAgain() throws {
        let (bloom, bond, relay) = try pairedCouple()
        // Bond's session is lost (state damaged), its account and stickiness are not.
        var r = bond.channel.record
        r.session = nil; r.sid = nil; r.prev = nil; r.prevSid = nil
        bond.store.put(r)
        try bond.restart()
        XCTAssertEqual(bond.channel.status, .repairing)
        XCTAssertEqual(relay.sendText(bond, "waits"), .notNow)
        XCTAssertTrue(relay.toBloom.isEmpty)
        // Repair: bond asks for a new session, bloom starts one, bond takes it.
        relay.settle(bloom, bond)
        XCTAssertEqual(bond.channel.status, .on)
        XCTAssertNotEqual(bloom.channel.record.sid, nil)
        XCTAssertEqual(bloom.channel.record.sid, bond.channel.record.sid)
        if case .sealed = relay.sendText(bond, "back") {} else { XCTFail() }
        XCTAssertEqual(texts(relay.deliver(bloom)), ["back"])
        // Nothing in the whole exchange was content outside Olm.
        XCTAssertEqual(bloom.channel.refusedCount, 0)
    }

    func testUnknownSessionStartsRepairOnceNotPerMessage() throws {
        let (bloom, bond, relay) = try pairedCouple()
        var r = bond.channel.record
        r.session = nil; r.sid = nil; r.prev = nil; r.prevSid = nil
        bond.store.put(r)
        try bond.restart()
        for i in 0..<5 { relay.sendText(bloom, "lost \(i)") }
        let res = relay.deliver(bond)
        XCTAssertEqual(res, Array(repeating: .failed(.unknownSession), count: 5))
        let control = bond.channel.takeControl()
        XCTAssertEqual(control.filter { $0.kind == OlmWire.keysKind && $0.extra["reset"] == "1" }.count, 1)
        XCTAssertTrue(bond.channel.takeControl().isEmpty)
    }

    // MARK: Identity

    func testReinstallIsVerifiedAndShownOnceAsANotice() throws {
        let (bloom, bond, relay) = try pairedCouple()
        relay.sendText(bloom, "sent before he reinstalled")
        let inFlight = relay.take(for: bond)
        try bond.reinstall(clock: 9_000)
        bond.channel.partnerCapabilities([OlmWire.capability])
        relay.settle(bloom, bond)
        XCTAssertEqual(bloom.channel.takeNotices(), [.partnerChanged])
        XCTAssertEqual(bloom.channel.takeNotices(), [])
        XCTAssertEqual(bond.channel.takeNotices(), [])
        // The old session's message cannot be opened on the new install, and is never shown.
        let old = bond.channel.open(sealed: inFlight)
        if case .content = old.first { XCTFail("old-session message must not open") }
        relay.sendText(bloom, "after")
        relay.sendText(bond, "me too")
        XCTAssertEqual(texts(relay.deliver(bond)), ["after"])
        XCTAssertEqual(texts(relay.deliver(bloom)), ["me too"])
        XCTAssertEqual(bloom.channel.status, .on)
    }

    func testRestoredBloomRepairsTheSessionToo() throws {
        let (bloom, bond, relay) = try pairedCouple()
        try bloom.reinstall(clock: 9_000)
        bloom.channel.partnerCapabilities([OlmWire.capability])
        relay.settle(bloom, bond)
        XCTAssertEqual(bond.channel.takeNotices(), [.partnerChanged])
        relay.sendText(bond, "welcome back")
        XCTAssertEqual(texts(relay.deliver(bloom)), ["welcome back"])
        relay.sendText(bloom, "thanks")
        XCTAssertEqual(texts(relay.deliver(bond)), ["thanks"])
    }

    func testAnnouncementWithAWrongMacIsRefused() throws {
        let (bloom, bond, relay) = try pairedCouple()
        let before = bloom.channel.record.partner
        let evil = RatchetAccount()
        let ids = try evil.identityKeys()
        let fk = try evil.generateFallbackKey()
        // Signed under a key that is not this pair's (what a server that swaps keys could do).
        let forged = OlmKeys.signed(gen: 99_999, ik: ids.curve25519, sk: ids.ed25519, fk: fk, tier: .k,
                                    reply: false, reset: true, pairingId: "pair-1", senderRole: "bond",
                                    pairingKey: Data(repeating: 1, count: 32))
        relay.send(bond, type: "app_event", OlmControl(kind: OlmWire.keysKind, extra: forged.extra).json())
        XCTAssertEqual(relay.deliver(bloom), [.refused(.badKeys)])
        XCTAssertEqual(bloom.channel.record.partner, before)
        XCTAssertEqual(bloom.channel.takeNotices(), [])
        // Right key, wrong sender role (a reflected announcement) is refused too.
        let reflected = OlmKeys.signed(gen: 99_999, ik: ids.curve25519, sk: ids.ed25519, fk: fk, tier: .k,
                                       reply: false, reset: false, pairingId: "pair-1", senderRole: "bloom",
                                       pairingKey: kTest)
        relay.send(bond, type: "app_event", OlmControl(kind: OlmWire.keysKind, extra: reflected.extra).json())
        XCTAssertEqual(relay.deliver(bloom), [.refused(.badKeys)])
        // A tampered field breaks the MAC.
        var tampered = OlmKeys.signed(gen: 99_999, ik: ids.curve25519, sk: ids.ed25519, fk: fk, tier: .k,
                                      reply: false, reset: false, pairingId: "pair-1", senderRole: "bond",
                                      pairingKey: kTest).extra
        tampered["fk"] = Data(repeating: 5, count: 32).base64EncodedString()
        relay.send(bond, type: "app_event", OlmControl(kind: OlmWire.keysKind, extra: tampered).json())
        XCTAssertEqual(relay.deliver(bloom), [.refused(.badKeys)])
    }

    func testAnOlderIdentityIsAReplayAndRefused() throws {
        let (bloom, bond, relay) = try pairedCouple()
        // Capture bond's first announcement, then reinstall bond (newer generation).
        let oldGen = bond.channel.record.gen
        let oldAccount = try RatchetAccount.fromPickle(pickle: bond.channel.record.account, key: try bond.store.pickleKey())
        try bond.reinstall(clock: 9_000)
        bond.channel.partnerCapabilities([OlmWire.capability])
        relay.settle(bloom, bond)
        _ = bloom.channel.takeNotices()
        let ids = try oldAccount.identityKeys()
        let replay = OlmKeys.signed(gen: oldGen, ik: ids.curve25519, sk: ids.ed25519, fk: Data(repeating: 9, count: 32),
                                    tier: .k, reply: false, reset: false, pairingId: "pair-1", senderRole: "bond",
                                    pairingKey: kTest)
        relay.send(bond, type: "app_event", OlmControl(kind: OlmWire.keysKind, extra: replay.extra).json())
        XCTAssertEqual(relay.deliver(bloom), [.refused(.badKeys)])
        XCTAssertEqual(bloom.channel.takeNotices(), [])
    }

    func testAPreKeyFromAnotherIdentityIsRefused() throws {
        let (_, bond, _) = try pairedCouple()
        let mallory = RatchetAccount()
        let bondIds = bond.channel.identityKey
        let fk = try XCTUnwrap(OlmWire.canonicalBase64(bond.channel.record.fk))
        let s = try mallory.createOutboundSession(partnerIdentityKey: bondIds, partnerFallbackKey: fk)
        let ct = try s.encrypt(plaintext: OlmWire.inner(type: "chat", payload: Data("hi".utf8)))
        let frame = OlmWire.encodeFrame(.init(messageType: ct.messageType, sessionId: try s.sessionId(), body: ct.body))
        XCTAssertEqual(bond.channel.open(rows: [OlmRow(id: "m", type: "chat", opened: frame, at: 1)]),
                       [.refused(.identityMismatch)])
    }

    // MARK: In-person key (psk_v2) tier

    func testOnTheInPersonKeyIdentitiesAreReboundUnderK2AndKIsRefused() throws {
        let (bloom, bond, relay) = try pairedCouple(k2: k2Test)
        XCTAssertEqual(bloom.channel.record.partner?.tier, .k)
        let sid = bloom.channel.record.sid
        bloom.outer.on = true
        bond.outer.on = true
        relay.settle(bloom, bond)
        XCTAssertEqual(bloom.channel.record.partner?.tier, .k2)
        XCTAssertEqual(bond.channel.record.partner?.tier, .k2)
        XCTAssertEqual(bloom.channel.record.sid, sid, "re-binding keeps the session")
        XCTAssertEqual(bloom.channel.takeNotices(), [])
        // A K-tier announcement (all a quantum attacker who broke X25519 could make) is refused.
        let evil = RatchetAccount()
        let ids = try evil.identityKeys()
        let forged = OlmKeys.signed(gen: 99_999, ik: ids.curve25519, sk: ids.ed25519,
                                    fk: try evil.generateFallbackKey(), tier: .k, reply: false, reset: true,
                                    pairingId: "pair-1", senderRole: "bond", pairingKey: kTest)
        relay.send(bond, type: "app_event", OlmControl(kind: OlmWire.keysKind, extra: forged.extra).json())
        XCTAssertEqual(relay.deliver(bloom), [.refused(.badKeys)])
    }

    // MARK: Type binding

    func testARowRelabelledToAnotherTypeIsRefused() throws {
        let (bloom, bond, relay) = try pairedCouple()
        relay.sendText(bloom, "a chat")
        guard case .opened(let frame) = bond.outer.open(type: "chat", ciphertext: relay.take(for: bond)[0].ciphertext) else {
            return XCTFail()
        }
        XCTAssertEqual(bond.channel.open(rows: [OlmRow(id: "x", type: "snapshot", opened: frame, at: 1)]),
                       [.refused(.typeMismatch)])
    }

    // MARK: Persist before send

    func testNothingIsSentThatWasNotPersisted() throws {
        let (bloom, bond, relay) = try pairedCouple()
        bloom.store.failWrites = true
        XCTAssertEqual(relay.sendText(bloom, "unsaved"), .failed)
        XCTAssertTrue(relay.toBond.isEmpty)
        bloom.store.failWrites = false
        try bloom.restart() // a crash right after: state is what was persisted
        relay.sendText(bloom, "saved")
        XCTAssertEqual(texts(relay.deliver(bond)), ["saved"])
        relay.sendText(bloom, "next")
        XCTAssertEqual(texts(relay.deliver(bond)), ["next"])
    }

    func testStatePersistsAcrossRestarts() throws {
        let (bloom, bond, relay) = try pairedCouple()
        for i in 0..<3 { relay.sendText(bloom, "\(i)") }
        try bloom.restart()
        try bond.restart()
        relay.sendText(bloom, "3")
        XCTAssertEqual(texts(relay.deliver(bond)), ["0", "1", "2", "3"])
        XCTAssertEqual(bond.channel.status, .on)
    }

    func testAnUnreadableRecordStartsANewIdentityButStaysOnOlm() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("olm-corrupt-\(UUID())")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = FileOlmStore(directory: dir, keys: FixedDeviceKey(Data(repeating: 3, count: 32)))
        let c1 = try OlmChannel(pairingId: "p", role: .bond, store: store, outer: FakeOuter(k: kTest))
        let ik1 = c1.identityKey
        try Data("garbage".utf8).write(to: store.fileURL(pairingId: "p"))
        let c2 = try OlmChannel(pairingId: "p", role: .bond, store: store, outer: FakeOuter(k: kTest))
        XCTAssertNotEqual(c2.identityKey, ik1)
        XCTAssertTrue(c2.record.olmOnly)
        XCTAssertEqual(c2.seal(type: "chat", plaintext: Data("x".utf8)), .notNow)
    }

    // MARK: Notification extension (read-only)

    func testPeekOpensFromACopyAndNeverWrites() throws {
        let (bloom, bond, relay) = try pairedCouple()
        relay.sendText(bloom, "for the lock screen")
        let row = relay.take(for: bond)[0]
        guard case .opened(let frame) = bond.outer.open(type: "chat", ciphertext: row.ciphertext) else { return XCTFail() }
        let before = bond.store.raw("pair-1")
        let writes = bond.store.writes
        XCTAssertEqual(OlmPeek.open(reader: bond.store, pairingId: "pair-1", type: "chat", opened: frame),
                       .content(Data("for the lock screen".utf8)))
        XCTAssertEqual(OlmPeek.open(reader: bond.store, pairingId: "pair-1", type: "chat", opened: frame),
                       .content(Data("for the lock screen".utf8)), "a second peek still opens: nothing was consumed")
        XCTAssertEqual(bond.store.raw("pair-1"), before)
        XCTAssertEqual(bond.store.writes, writes)
        // The app opens the same row later, from the stored state.
        XCTAssertEqual(texts(bond.channel.open(sealed: [row])), ["for the lock screen"])
    }

    func testPeekShowsGenericWhenOpeningWouldChangeState() throws {
        let bloom = try Phone(.bloom, k: kTest)
        let bond = try Phone(.bond, k: kTest)
        let relay = Relay()
        bloom.channel.partnerCapabilities([OlmWire.capability])
        bond.channel.partnerCapabilities([OlmWire.capability])
        relay.flushControl(bond); relay.deliver(bloom)
        relay.flushControl(bloom)
        let control = relay.take(for: bond)
        bond.channel.open(sealed: control.filter { row in
            guard case .opened(let d) = bond.outer.open(type: row.type, ciphertext: row.ciphertext) else { return false }
            return !OlmWire.isFrame(d)
        })
        // Bloom's first message starts a new session on bond: the extension must not do that.
        relay.sendText(bloom, "first")
        let row = relay.take(for: bond)[0]
        guard case .opened(let frame) = bond.outer.open(type: "chat", ciphertext: row.ciphertext) else { return XCTFail() }
        let before = bond.store.raw("pair-1")
        XCTAssertEqual(OlmPeek.open(reader: bond.store, pairingId: "pair-1", type: "chat", opened: frame), .generic)
        XCTAssertEqual(bond.store.raw("pair-1"), before)
        XCTAssertEqual(texts(bond.channel.open(sealed: [row])), ["first"])
    }

    func testPeekRefusesOuterOnlyContentAfterTheLock() throws {
        let (_, bond, _) = try pairedCouple()
        XCTAssertEqual(OlmPeek.open(reader: bond.store, pairingId: "pair-1", type: "chat",
                                    opened: Data("{\"text\":\"plain\"}".utf8)), .generic)
        // Before any Olm: outer-only content is what every message is.
        let fresh = MemoryOlmStore()
        XCTAssertEqual(OlmPeek.open(reader: fresh, pairingId: "pair-1", type: "chat", opened: Data("hi".utf8)),
                       .content(Data("hi".utf8)))
    }

    // MARK: One writer

    func testConcurrentSendsFromManyThreadsStayConsistent() throws {
        let (bloom, bond, relay) = try pairedCouple()
        let lock = NSLock()
        var sealed: [(Int, String)] = []
        DispatchQueue.concurrentPerform(iterations: 64) { i in
            if case .sealed(let s) = bloom.channel.seal(type: "chat", plaintext: Data("c\(i)".utf8)) {
                lock.lock(); sealed.append((i, s)); lock.unlock()
            }
        }
        XCTAssertEqual(sealed.count, 64)
        for (i, s) in sealed {
            relay.at += 1
            relay.toBond.append(OlmSealedRow(id: "c\(i)", type: "chat", ciphertext: s, at: relay.at))
        }
        XCTAssertEqual(Set(texts(relay.deliver(bond))), Set((0..<64).map { "c\($0)" }))
    }
}
