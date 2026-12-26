// SPDX-License-Identifier: Apache-2.0
import XCTest
import PinkyRatchet

/// Cross-platform smoke test: the same handshake + exchange as
/// kotlin's RatchetSmokeTest and the Rust tests.
final class PinkyRatchetTests: XCTestCase {
    private let key = Data(repeating: 7, count: 32)

    func testHandshakeAndExchange() throws {
        XCTAssertEqual(vodozemacVersion(), "0.12.0")
        let alice = RatchetAccount()
        let bob = RatchetAccount()
        let bobIds = try bob.identityKeys()
        XCTAssertEqual(bobIds.curve25519.count, 32)
        XCTAssertEqual(bobIds.ed25519.count, 32)
        let fallback = try bob.generateFallbackKey()
        try bob.markKeysAsPublished()

        let a = try alice.createOutboundSession(partnerIdentityKey: bobIds.curve25519,
                                                partnerFallbackKey: fallback)
        let first = try a.encrypt(plaintext: Data("hello bob".utf8))
        XCTAssertEqual(first.messageType, 0)

        let inbound = try bob.createInboundSession(
            partnerIdentityKey: try alice.identityKeys().curve25519, message: first)
        XCTAssertEqual(String(decoding: inbound.plaintext, as: UTF8.self), "hello bob")
        let b = inbound.session
        XCTAssertEqual(try a.sessionId(), try b.sessionId())

        for i in 0..<50 {
            let toBob = try a.encrypt(plaintext: Data("a\(i)".utf8))
            XCTAssertEqual(String(decoding: try b.decrypt(message: toBob), as: UTF8.self), "a\(i)")
            let toAlice = try b.encrypt(plaintext: Data("b\(i)".utf8))
            XCTAssertEqual(toAlice.messageType, 1)
            XCTAssertEqual(String(decoding: try a.decrypt(message: toAlice), as: UTF8.self), "b\(i)")
        }

        // Tampered message: typed error, state unchanged, genuine one still opens.
        let msg = try a.encrypt(plaintext: Data("real".utf8))
        var body = msg.body
        body[body.count - 1] ^= 1
        let before = try b.pickle(key: key)
        XCTAssertThrowsError(try b.decrypt(message: OlmCiphertext(messageType: msg.messageType, body: body))) {
            guard case RatchetError.DecryptionFailed = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertEqual(try b.pickle(key: key), before)
        XCTAssertEqual(String(decoding: try b.decrypt(message: msg), as: UTF8.self), "real")

        // Pickle roundtrip.
        let b2 = try RatchetSession.fromPickle(pickle: try b.pickle(key: key), key: key)
        let alice2 = try RatchetAccount.fromPickle(pickle: try alice.pickle(key: key), key: key)
        XCTAssertEqual(try alice2.identityKeys(), try alice.identityKeys())
        let late = try a.encrypt(plaintext: Data("after restore".utf8))
        XCTAssertEqual(String(decoding: try b2.decrypt(message: late), as: UTF8.self), "after restore")
    }

    func testLowOrderKeyRejected() throws {
        let alice = RatchetAccount()
        let bob = RatchetAccount()
        let fallback = try bob.generateFallbackKey()
        XCTAssertThrowsError(try alice.createOutboundSession(
            partnerIdentityKey: Data(count: 32), partnerFallbackKey: fallback)) {
            guard case RatchetError.NonContributoryKey = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertThrowsError(try alice.createOutboundSession(
            partnerIdentityKey: Data(count: 31), partnerFallbackKey: fallback)) {
            guard case RatchetError.InvalidKey = $0 else { return XCTFail("\($0)") }
        }
        XCTAssertThrowsError(try bob.pickle(key: Data(count: 5)))
    }
}
