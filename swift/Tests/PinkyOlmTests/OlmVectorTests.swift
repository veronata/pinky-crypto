// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest
import PinkyRatchet
@testable import PinkyOlm

/// Shared vectors with kotlin (OlmVectorTest.kt), in the pinky-crypto style:
///
/// - vectors/olm-v1-vectors.json: the byte formats (lp, binding keys, the olm_keys MAC, frames,
///   inner plaintext) and inputs both platforms must refuse. Written here, asserted on both.
/// - vectors/olm-v1-transcript-ios.json: a live exchange made by THIS code (records, frames,
///   announcements, out-of-order, duplicates, a downgrade). Android loads the records and must
///   open every row with the same result.
/// - vectors/olm-v1-transcript-android.json: the same, made by Kotlin; asserted here.
///
/// Regenerate: OLM_WRITE_VECTORS=1 swift test --filter OlmVectorTests (then the Kotlin side with
/// -PwriteOlmVectors). vodozemac is the same Rust core on both, so what these pin is OUR framing,
/// MACs, record format and state machine.
final class OlmVectorTests: XCTestCase {
    static let docs = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("vectors")
    static var write: Bool { ProcessInfo.processInfo.environment["OLM_WRITE_VECTORS"] == "1" }

    // MARK: Wire

    func testWireVectors() throws {
        let url = Self.docs.appendingPathComponent("olm-v1-vectors.json")
        if Self.write { try Self.writeJSON(Self.makeWire(), to: url) }
        let v = try Self.readJSON(url)
        let wire = try XCTUnwrap(v["wire"] as? [String: Any])

        for c in try XCTUnwrap(wire["lp"] as? [[String: Any]]) {
            XCTAssertEqual(OlmWire.lp(c["in"] as! String).hex, c["hex"] as! String)
        }
        for c in try XCTUnwrap(wire["bindingKey"] as? [[String: Any]]) {
            let tier = OlmTier(rawValue: c["tier"] as! String)!
            XCTAssertEqual(OlmWire.bindingKey(tier: tier, pairingKey: Data(hex: c["pairingKeyHex"] as! String)).hex,
                           c["keyHex"] as! String)
        }
        for c in try XCTUnwrap(wire["keys"] as? [[String: Any]]) {
            let extra = c["extra"] as! [String: String]
            let keys = try XCTUnwrap(OlmKeys(extra: extra))
            let pid = c["pairingId"] as! String, role = c["senderRole"] as! String
            XCTAssertEqual(keys.macInput(pairingId: pid, senderRole: role).hex, c["macInputHex"] as! String)
            XCTAssertTrue(keys.verifies(pairingId: pid, senderRole: role, pairingKey: Data(hex: c["pairingKeyHex"] as! String)))
            let resigned = OlmKeys.signed(gen: keys.gen, ik: keys.ik, sk: keys.sk, fk: keys.fk, tier: keys.tier,
                                          reply: keys.reply, reset: keys.reset, pairingId: pid, senderRole: role,
                                          pairingKey: Data(hex: c["pairingKeyHex"] as! String))
            XCTAssertEqual(resigned.extra, extra)
        }
        for e in try XCTUnwrap(wire["badKeysExtra"] as? [[String: String]]) {
            XCTAssertNil(OlmKeys(extra: e), e.description)
        }
        for c in try XCTUnwrap(wire["frames"] as? [[String: Any]]) {
            let f = OlmWire.Frame(messageType: UInt8(c["t"] as! Int), sessionId: c["sid"] as! String,
                                  body: Data(base64Encoded: c["bodyB64"] as! String)!)
            XCTAssertEqual(OlmWire.encodeFrame(f).hex, c["hex"] as! String)
            XCTAssertEqual(OlmWire.decodeFrame(Data(hex: c["hex"] as! String)), f)
        }
        for h in try XCTUnwrap(wire["badFramesHex"] as? [String]) {
            XCTAssertNil(OlmWire.decodeFrame(Data(hex: h)), h)
        }
        for c in try XCTUnwrap(wire["inner"] as? [[String: Any]]) {
            let d = OlmWire.inner(type: c["type"] as! String, payload: Data((c["payloadUtf8"] as! String).utf8))
            XCTAssertEqual(d.hex, c["hex"] as! String)
            XCTAssertEqual(OlmWire.splitInner(d)?.type, c["type"] as? String)
        }
        for h in try XCTUnwrap(wire["badInnerHex"] as? [String]) {
            XCTAssertNil(OlmWire.splitInner(Data(hex: h)), h)
        }
        let constants = try XCTUnwrap(v["constants"] as? [String: Any])
        XCTAssertEqual(constants["capability"] as? String, OlmWire.capability)
        XCTAssertEqual(Set(constants["olmTypes"] as! [String]), OlmWire.olmTypes)
        XCTAssertEqual(constants["keysKind"] as? String, OlmWire.keysKind)
        XCTAssertEqual(constants["startKind"] as? String, OlmWire.startKind)
    }

    static func makeWire() -> [String: Any] {
        let k = Data((0..<32).map { UInt8($0) })
        let k2 = Data((0..<32).map { UInt8(255 - $0) })
        let ik = Data((0..<32).map { UInt8($0 &+ 0x40) })
        let sk = Data((0..<32).map { UInt8($0 &+ 0x80) })
        let fk = Data((0..<32).map { UInt8($0 &+ 0xC0) })
        var keys: [[String: Any]] = []
        for (tier, key, role, reply, reset) in [(OlmTier.k, k, "bloom", false, false), (.k, k, "bond", true, false),
                                                (.k2, k2, "bond", false, true), (.k2, k2, "bloom", true, true)] {
            let s = OlmKeys.signed(gen: 1_765_800_000_000, ik: ik, sk: sk, fk: fk, tier: tier, reply: reply, reset: reset,
                                   pairingId: "d02fdb03b9860ce0d22113e1b9068454", senderRole: role, pairingKey: key)
            keys.append(["pairingId": "d02fdb03b9860ce0d22113e1b9068454", "senderRole": role,
                         "pairingKeyHex": key.hex, "extra": s.extra,
                         "macInputHex": s.macInput(pairingId: "d02fdb03b9860ce0d22113e1b9068454", senderRole: role).hex])
        }
        let good = keys[0]["extra"] as! [String: String]
        func with(_ k: String, _ v: String?) -> [String: String] { var e = good; e[k] = v; return e }
        let bad: [[String: String]] = [
            with("v", "2"), with("v", nil), with("gen", "01"), with("gen", "0"), with("gen", "-5"), with("gen", "x"),
            with("ik", Data(repeating: 1, count: 31).base64EncodedString()), with("sk", "not base64"),
            with("fk", Data(repeating: 1, count: 32).base64EncodedString().replacingOccurrences(of: "=", with: "")),
            with("tier", "k3"), with("reply", "2"), with("reset", "true"), with("mac", nil),
        ]
        let frames: [[String: Any]] = [
            (0, "Ab+/cdEF0123", Data([3, 10, 32, 7, 1, 2, 3])), (1, "x", Data([3])),
            (1, "sessionidsessionidsessionidsessionidsessionid1234567890123456", Data(repeating: 0xEE, count: 40)),
        ].map { t, sid, body in
            let f = OlmWire.Frame(messageType: UInt8(t), sessionId: sid, body: body)
            return ["t": t, "sid": sid, "bodyB64": body.base64EncodedString(), "hex": OlmWire.encodeFrame(f).hex]
        }
        let badFrames: [Data] = [
            Data("olm1.0.s.AQ==".utf8),                          // no NUL
            Data([0x00]) + Data("olm2.0.s.AQ==".utf8),           // other version
            Data([0x00]) + Data("olm1.2.s.AQ==".utf8),           // unknown type
            Data([0x00]) + Data("olm1.0..AQ==".utf8),            // empty session id
            Data([0x00]) + Data("olm1.0.s.AQ".utf8),             // non-canonical base64
            Data([0x00]) + Data("olm1.0.s.t.AQ==".utf8),         // four parts
            Data([0x00]) + Data("olm1.0.s.".utf8),               // empty body
            Data([0x00]) + Data("olm1.0.\(String(repeating: "s", count: 65)).AQ==".utf8), // id too long
            Data([0x00, 0x6F, 0x6C]),                            // short
        ]
        let inner: [[String: Any]] = [("chat", "{\"text\":\"hey\"}"), ("app_event", ""), ("snapshot", "{}")].map { t, p in
            ["type": t, "payloadUtf8": p, "hex": OlmWire.inner(type: t, payload: Data(p.utf8)).hex]
        }
        let badInner: [Data] = [Data([0, 0, 0]), Data([0, 0, 0, 9, 0x61]), Data([0, 0, 0, 65]) + Data(repeating: 0x61, count: 65),
                                Data([0, 0, 0, 2, 0xFF, 0xFE])]
        return [
            "meta": ["protocol": "olm_v1",
                     "description": "PinkyBloom/PinkyBond olm_v1 wire vectors (spec/OLM-V1-SPEC.md). Generated by swift/Tests/PinkyOlmTests/OlmVectorTests.swift; asserted there and by kotlin OlmVectorTest.kt.",
                     "vodozemac": vodozemacVersion()],
            "constants": ["capability": OlmWire.capability, "olmTypes": OlmWire.olmTypes.sorted(),
                          "keysKind": OlmWire.keysKind, "startKind": OlmWire.startKind,
                          "bindingSaltK": "PinkyBond-v1-olm-identity", "bindingSaltK2": "PinkyBond-v2-olm-identity",
                          "keysLabel": OlmWire.keysLabel, "frameMagicHex": Data(OlmWire.magic).hex],
            "wire": [
                "lp": ["", "chat", OlmWire.keysLabel, "привет"].map { ["in": $0, "hex": OlmWire.lp($0).hex] },
                "bindingKey": [["tier": "k", "pairingKeyHex": k.hex, "keyHex": OlmWire.bindingKey(tier: .k, pairingKey: k).hex],
                               ["tier": "k2", "pairingKeyHex": k2.hex, "keyHex": OlmWire.bindingKey(tier: .k2, pairingKey: k2).hex]],
                "keys": keys,
                "badKeysExtra": bad,
                "frames": frames,
                "badFramesHex": badFrames.map(\.hex),
                "inner": inner,
                "badInnerHex": badInner.map(\.hex),
            ],
        ]
    }

    // MARK: Transcripts

    func testTranscriptFromAndroidOpensHere() throws {
        let url = Self.docs.appendingPathComponent("olm-v1-transcript-android.json")
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw XCTSkip("olm-v1-transcript-android.json not generated yet (run the Kotlin OlmVectorTest)")
        }
        try Self.verifyTranscript(try Self.readJSON(url))
    }

    func testTranscriptFromIOSOpensHere() throws {
        let url = Self.docs.appendingPathComponent("olm-v1-transcript-ios.json")
        if Self.write { try Self.writeJSON(try Self.makeTranscript(), to: url) }
        try Self.verifyTranscript(try Self.readJSON(url))
    }

    static func describe(_ r: OlmOpenResult) -> String {
        switch r {
        case .content(let d): return "content:" + String(decoding: d, as: UTF8.self)
        case .control: return "control"
        case .duplicate: return "duplicate"
        case .refused(let x): return "refused:" + x.rawValue
        case .failed(let x): return "failed:" + x.rawValue
        }
    }

    static let transcriptK = Data((0..<32).map { UInt8($0 &* 3) })
    static let transcriptPairing = "7e57a1c0ffee00000000000000000001"

    /// Bloom and Bond, live: Bond announces, Bloom starts the session; Bond's state is captured
    /// before it hears anything, Bloom's before Bond answers. The rows are the OUTER plaintexts.
    static func makeTranscript() throws -> [String: Any] {
        let bloom = try Phone(.bloom, pairingId: transcriptPairing, k: transcriptK)
        let bond = try Phone(.bond, pairingId: transcriptPairing, k: transcriptK)
        let relay = Relay()
        bloom.channel.partnerCapabilities([OlmWire.capability])
        bond.channel.partnerCapabilities([OlmWire.capability])
        relay.flushControl(bond)
        relay.deliver(bloom)
        let bondBefore = bond.channel.record

        func opened(_ rows: [OlmSealedRow]) -> [[String: Any]] {
            rows.map { r in
                guard case .opened(let d) = bloom.outer.open(type: r.type, ciphertext: r.ciphertext) else { fatalError() }
                return ["id": r.id, "type": r.type, "at": r.at, "openedB64": d.base64EncodedString()]
            }
        }
        // Batch 1: bloom's announcement + start, five messages, a snapshot; m2/m3 swapped, m1 twice.
        relay.flushControl(bloom)
        for i in 0..<5 { relay.sendText(bloom, "{\"text\":\"m\(i)\"}") }
        relay.send(bloom, type: "snapshot", Data("{\"phase\":\"luteal\"}".utf8))
        var b1 = relay.take(for: bond)
        // m2 and m3 swap places in time: m3 is opened first, m2 from a skipped key.
        let (a4, a5) = (b1[4], b1[5])
        b1[4] = OlmSealedRow(id: a4.id, type: a4.type, ciphertext: a4.ciphertext, at: a5.at)
        b1[5] = OlmSealedRow(id: a5.id, type: a5.type, ciphertext: a5.ciphertext, at: a4.at)
        let m1 = b1[3]
        b1.append(OlmSealedRow(id: m1.id + "-again", type: m1.type, ciphertext: m1.ciphertext, at: relay.at + 1))
        let b1Results = bond.channel.open(sealed: b1)
        // Batch 2: outer-only content after the lock (refused), and one more Olm message.
        let forged = bloom.outer.seal(type: "chat", plaintext: Data("{\"text\":\"outer only\"}".utf8))!
        relay.post(from: bloom, type: "chat", sealed: forged)
        relay.sendText(bloom, "{\"text\":\"m5\"}")
        let b2 = relay.take(for: bond)
        let b2Results = bond.channel.open(sealed: b2)

        // Reply: bond → bloom.
        let bloomBefore = bloom.channel.record
        relay.flushControl(bond)
        relay.sendText(bond, "{\"text\":\"r0\"}")
        relay.send(bond, type: "app_event", OlmWire.appEventJSON(kind: "reaction", extra: ["e": "❤️"], eventID: "ev", timestamp: 2))
        let r1 = relay.take(for: bloom)
        let r1Results = bloom.channel.open(sealed: r1)

        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        func recordJSON(_ r: OlmRecord) throws -> Any { try JSONSerialization.jsonObject(with: enc.encode(r)) }
        return [
            "meta": ["protocol": "olm_v1", "madeBy": "ios",
                     "description": "A live olm_v1 exchange made by the Swift implementation. Load each record with pickleKeyHex, open each batch in order with open(rows:), expect the results."],
            "pairingId": transcriptPairing,
            "kHex": transcriptK.hex,
            "pickleKeyHex": try bond.store.pickleKey().hex,
            "bond": ["record": try recordJSON(bondBefore),
                     "batches": [opened(b1), opened(b2)],
                     "expect": [b1Results.map(describe), b2Results.map(describe)]],
            "bloom": ["record": try recordJSON(bloomBefore),
                      "batches": [opened(r1)],
                      "expect": [r1Results.map(describe)]],
        ]
    }

    static func verifyTranscript(_ v: [String: Any]) throws {
        let pid = v["pairingId"] as! String
        let k = Data(hex: v["kHex"] as! String)
        let pk = Data(hex: v["pickleKeyHex"] as! String)
        for role in [OlmRole.bond, .bloom] {
            let side = v[role.rawValue] as! [String: Any]
            let recData = try JSONSerialization.data(withJSONObject: side["record"]!)
            let rec = try JSONDecoder().decode(OlmRecord.self, from: recData)
            let store = MemoryOlmStore(pickleKey: pk)
            store.put(rec)
            let ch = try OlmChannel(pairingId: pid, role: role, store: store, outer: FakeOuter(k: k), now: { 5_000 })
            XCTAssertEqual(ch.record.account, rec.account, "the record loaded as-is (no new identity)")
            let batches = side["batches"] as! [[[String: Any]]]
            let expect = side["expect"] as! [[String]]
            XCTAssertFalse(batches.isEmpty)
            for (b, rows) in batches.enumerated() {
                let got = ch.open(rows: rows.map {
                    OlmRow(id: $0["id"] as! String, type: $0["type"] as! String,
                           opened: Data(base64Encoded: $0["openedB64"] as! String)!, at: ($0["at"] as! NSNumber).doubleValue)
                }).map(describe)
                XCTAssertEqual(got, expect[b], "\(role.rawValue) batch \(b)")
            }
        }
    }

    // MARK: JSON helpers

    static func readJSON(_ url: URL) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    static func writeJSON(_ obj: Any, to url: URL) throws {
        let d = try JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        try d.write(to: url)
    }
}

extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
    init(hex: String) {
        var d = Data()
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            d.append(UInt8(hex[i..<j], radix: 16)!)
            i = j
        }
        self = d
    }
}
