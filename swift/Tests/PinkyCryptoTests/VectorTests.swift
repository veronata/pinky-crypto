// SPDX-License-Identifier: Apache-2.0
//
// Runs every shared vector in ../../vectors against the Swift (CryptoKit) reference code.
import CryptoKit
import Foundation
import XCTest
@testable import PinkyCrypto

// MARK: - Helpers

enum Vectors {
    static let dir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("vectors")

    static func load(_ name: String) throws -> [String: Any] {
        let data = try Data(contentsOf: dir.appendingPathComponent(name))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }
}

func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

func unhex(_ s: String) -> Data {
    var out = Data()
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        out.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return out
}

func b64(_ s: String) -> Data { Data(base64Encoded: s)! }

extension Dictionary where Key == String, Value == Any {
    func s(_ k: String) -> String { self[k] as! String }
    func optS(_ k: String) -> String? { self[k] as? String }
    func d(_ k: String) -> [String: Any] { self[k] as! [String: Any] }
    func a(_ k: String) -> [[String: Any]] { self[k] as! [[String: Any]] }
    func i64(_ k: String) -> Int64 { (self[k] as! NSNumber).int64Value }
    func int(_ k: String) -> Int { (self[k] as! NSNumber).intValue }
    func bool(_ k: String) -> Bool { (self[k] as! NSNumber).boolValue }
}

/// The reference's seeded generator: SHA256("<seed>:<ctr>") blocks, concatenated, truncated.
func seeded(_ seed: String, _ length: Int) -> Data {
    var out = Data()
    var ctr = 0
    while out.count < length {
        out.append(contentsOf: SHA256.hash(data: Data("\(seed):\(ctr)".utf8)))
        ctr += 1
    }
    return out.prefix(length)
}

// MARK: - Core crypto

final class CoreCryptoVectorTests: XCTestCase {
    let crypto = PinkyCrypto()

    func testAppFixtureKeysAndDerivations() throws {
        let fx = try Vectors.load("interop-vectors-crypto.json")
        let keys = fx.d("keys")
        let privA = unhex(keys.s("privateAHex")), privB = unhex(keys.s("privateBHex"))
        let pubA = try XCTUnwrap(crypto.publicKey(from: privA)), pubB = try XCTUnwrap(crypto.publicKey(from: privB))
        XCTAssertEqual(pubA.base64EncodedString(), keys.s("publicABase64"))
        XCTAssertEqual(pubB.base64EncodedString(), keys.s("publicBBase64"))
        let s = try XCTUnwrap(crypto.deriveSharedSecret(ownPrivateKeyData: privA, partnerPublicKeyData: pubB))
        XCTAssertEqual(hex(s), keys.s("sessionKeyHex"))
        XCTAssertEqual(crypto.deriveSharedSecret(ownPrivateKeyData: privB, partnerPublicKeyData: pubA), s)
        XCTAssertEqual(crypto.generatePairingID(ownPublicKey: pubB, partnerPublicKey: pubA), keys.s("pairingID"))
        XCTAssertEqual(hex(crypto.deriveRelayAuthKey(from: s)), keys.s("relayAuthKeyHex"))
        XCTAssertEqual(crypto.deriveVerificationCode(from: s), keys.s("verificationCode"))
        XCTAssertEqual(crypto.sha256Hex(fx.d("sha256Hex").s("input")), fx.d("sha256Hex").s("output"))

        for g in fx.a("gcm") {
            let sealed = try AES.GCM.seal(Data(g.s("plaintext").utf8), using: SymmetricKey(data: s),
                                          nonce: AES.GCM.Nonce(data: unhex(g.s("nonceHex"))))
            XCTAssertEqual(sealed.combined?.base64EncodedString(), g.s("combinedBase64"))
            XCTAssertEqual(crypto.decryptMessage(g.s("combinedBase64"), using: s), g.s("plaintext"))
        }
    }

    func testKeyAgreement() throws {
        let v = try Vectors.load("pinky-crypto-vectors.json")
        for c in v.a("keyAgreement") {
            let name = c.s("name")
            let a = unhex(c.s("privateAHex")), b = unhex(c.s("privateBHex"))
            let pubA = try XCTUnwrap(crypto.publicKey(from: a)), pubB = try XCTUnwrap(crypto.publicKey(from: b))
            XCTAssertEqual(pubA.base64EncodedString(), c.s("publicABase64"), name)
            XCTAssertEqual(pubB.base64EncodedString(), c.s("publicBBase64"), name)
            let raw = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: a)
                .sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: pubB))
            XCTAssertEqual(raw.withUnsafeBytes { hex(Data($0)) }, c.s("x25519SharedHex"), name)
            let s = try XCTUnwrap(crypto.deriveSharedSecret(ownPrivateKeyData: b, partnerPublicKeyData: pubA), name)
            XCTAssertEqual(hex(s), c.s("sessionKeyHex"), name)
            XCTAssertEqual(crypto.generatePairingID(ownPublicKey: pubA, partnerPublicKey: pubB), c.s("pairingID"), name)
            XCTAssertEqual(hex(crypto.deriveRelayAuthKey(from: s)), c.s("relayAuthKeyHex"), name)
            XCTAssertEqual(crypto.deriveVerificationCode(from: s), c.s("verificationCode"), name)
            XCTAssertEqual(KeyInLink.checkPayload(sessionKey: s), c.s("checkPayload"), name)
        }
        let a = unhex(v.a("keyAgreement")[0].s("privateAHex"))
        for l in v.a("lowOrderPublicKeys") {
            XCTAssertNil(crypto.deriveSharedSecret(ownPrivateKeyData: a, partnerPublicKeyData: unhex(l.s("publicKeyHex"))), l.s("name"))
        }
    }

    func testPairingIdUnsignedOrder() throws {
        let v = try Vectors.load("pinky-crypto-vectors.json")
        for c in v.a("pairingId") {
            let a = b64(c.s("aBase64")), b = b64(c.s("bBase64"))
            XCTAssertEqual(crypto.generatePairingID(ownPublicKey: a, partnerPublicKey: b), c.s("pairingID"), c.s("name"))
            XCTAssertEqual(crypto.generatePairingID(ownPublicKey: b, partnerPublicKey: a), c.s("pairingID"), c.s("name"))
        }
    }

    func testGcm() throws {
        let v = try Vectors.load("pinky-crypto-vectors.json")
        let gcm = v.d("gcm")
        let key = unhex(gcm.s("keyHex"))
        for c in gcm.a("cases") {
            let sealed = try AES.GCM.seal(unhex(c.s("plaintextHex")), using: SymmetricKey(data: key),
                                          nonce: AES.GCM.Nonce(data: unhex(c.s("nonceHex"))))
            XCTAssertEqual(sealed.combined?.base64EncodedString(), c.s("combinedBase64"), c.s("name"))
            XCTAssertEqual(crypto.decrypt(b64(c.s("combinedBase64")), using: key).map(hex), c.s("plaintextHex"), c.s("name"))
        }
        for f in gcm.a("mustFail") {
            XCTAssertNil(crypto.decrypt(Data(base64Encoded: f.s("combinedBase64")) ?? Data(), using: key), f.s("name"))
        }
        let one = try XCTUnwrap(crypto.encryptMessage("same", using: key))
        let two = try XCTUnwrap(crypto.encryptMessage("same", using: key))
        XCTAssertNotEqual(one, two, "random nonce per message")
        XCTAssertEqual(crypto.decryptMessage(one, using: key), "same")
    }

    func testVerificationCodes() throws {
        let v = try Vectors.load("pinky-crypto-vectors.json")
        for c in v.a("verificationCodes") {
            XCTAssertEqual(crypto.deriveVerificationCode(from: unhex(c.s("sessionKeyHex"))), c.s("code"))
        }
    }

    func testCallFingerprintBinding() throws {
        let v = try Vectors.load("pinky-crypto-vectors.json")
        let ck = v.d("callKeyExchange")
        let key = unhex(ck.s("sessionKeyHex"))
        for m in ck.a("macs") {
            let pv = Data(m.s("publicValueUtf8").utf8)
            XCTAssertEqual(crypto.callKeyExchangeMAC(publicValue: pv, callID: m.s("callId"), role: m.s("role"), sharedSecret: key), m.s("macBase64"))
            XCTAssertTrue(crypto.verifyCallKeyExchangeMAC(m.s("macBase64"), publicValue: pv, callID: m.s("callId"), role: m.s("role"), sharedSecret: key))
        }
        for c in ck.a("fingerprintChecks") {
            let s = c.d("signal")
            let signal = CallSignal(callID: s.s("callId"), sdp: s.optS("sdp"), dtlsFingerprint: s.optS("dtlsFingerprint"),
                                    fingerprintMAC: s.optS("fingerprintMac"), senderRole: s.s("senderRole"))
            XCTAssertEqual(CallSignal.verifyFingerprint(signal, sessionKey: key, ownRole: c.s("ownRole")), c.bool("expect"), c.s("name"))
        }
        for c in ck.a("sdpFingerprints") {
            XCTAssertEqual(CallSignal.fingerprintFromSDP(c.s("sdp")), c.optS("fingerprint"), c.s("name"))
        }
        let div = v.d("knownDivergences")
        for d in div.a("sdpFingerprint") {
            XCTAssertEqual(CallSignal.fingerprintFromSDP(d.s("sdp")), d.optS("swift"), d.s("name"))
        }
        for d in div.a("callKeyExchangeMacEncoding") {
            XCTAssertEqual(crypto.verifyCallKeyExchangeMAC(d.s("macBase64"), publicValue: Data(d.s("publicValueUtf8").utf8),
                                                           callID: d.s("callId"), role: d.s("role"), sharedSecret: key),
                           d.bool("swift"), d.s("name"))
        }
    }
}

// MARK: - Relay authentication

final class RelayAuthVectorTests: XCTestCase {
    let crypto = PinkyCrypto()

    /// canonical + MAC, and — when the timestamp is a whole second, so the Date round trip is exact —
    /// the full `RelayCallSigner.signed` output from the SESSION key (which also checks the derivation).
    func check(_ vec: [String: Any], pairingId: String, sessionKey: Data?, relayKey: Data,
               file: StaticString = #filePath, line: UInt = #line) {
        let fn = vec.s("fn")
        let role = vec.optS("role").flatMap { $0.isEmpty ? nil : $0 }
        let digest = vec.optS("argDigest").flatMap { $0.isEmpty ? nil : $0 }
        let ts = vec.i64("authTs")
        let canonical = RelayCallSigner.canonical(fn: fn, pairingId: pairingId, role: role, argDigest: digest,
                                                  nonce: vec.s("authNonce"), tsMillis: ts)
        XCTAssertEqual(canonical, vec.s("canonical"), fn, file: file, line: line)
        XCTAssertEqual(crypto.relayAuthMAC(message: canonical, keyData: relayKey), vec.s("macBase64"), fn, file: file, line: line)
        if let sessionKey, ts % 1000 == 0 {
            let signed = RelayCallSigner.signed(["x": 1], fn: fn, pairingId: pairingId, role: role,
                                                argDigestInput: vec.optS("argDigestInput"), secret: sessionKey,
                                                now: Date(timeIntervalSince1970: Double(ts / 1000)), nonce: vec.s("authNonce"))
            XCTAssertEqual(signed["authMac"] as? String, vec.s("macBase64"), fn, file: file, line: line)
            XCTAssertEqual(signed["authTs"] as? Double, Double(ts), fn, file: file, line: line)
            XCTAssertEqual(signed["authNonce"] as? String, vec.s("authNonce"), fn, file: file, line: line)
            XCTAssertEqual(signed["x"] as? Int, 1, fn, file: file, line: line)
        }
    }

    func testAppFixture() throws {
        let fx = try Vectors.load("interop-vectors-crypto.json")
        let keys = fx.d("keys")
        for r in fx.a("relayAuth") {
            check(r, pairingId: keys.s("pairingID"), sessionKey: nil, relayKey: unhex(keys.s("relayAuthKeyHex")))
        }
    }

    func testCallLogVectors() throws {
        let fx = try Vectors.load("relay-auth-calls-vectors.json")
        let session = unhex(try Vectors.load("interop-vectors-crypto.json").d("keys").s("sessionKeyHex"))
        XCTAssertEqual(hex(crypto.deriveRelayAuthKey(from: session)), fx.s("relayAuthKeyHex"))
        for r in fx.a("vectors") {
            check(r, pairingId: fx.s("pairingId"), sessionKey: nil, relayKey: unhex(fx.s("relayAuthKeyHex")))
        }
    }

    func testPinkyCryptoRelayVectors() throws {
        let v = try Vectors.load("pinky-crypto-vectors.json")
        let ra = v.d("relayAuth")
        let session = unhex(v.s("sessionKeyHex"))
        XCTAssertEqual(hex(crypto.deriveRelayAuthKey(from: session)), ra.s("relayAuthKeyHex"))
        for r in ra.a("vectors") {
            if let input = r.optS("argDigestInput") {
                XCTAssertEqual(crypto.sha256Hex(input), r.s("argDigest"), r.s("fn"))
            }
            // The digest inputs the Swift app builds itself.
            if let helper = r["helper"] as? [String: Any] {
                let args = helper["args"] as! [Any]
                switch helper.s("name") {
                case "registerDeviceToken":
                    XCTAssertEqual(RelayCallSigner.registrationDigestInput(platform: args[0] as! String, apnsToken: args[1] as? String,
                                                                         voipToken: args[2] as? String, fcmToken: args[3] as? String),
                                   r.s("argDigestInput"))
                case "togetherInvite":
                    XCTAssertEqual(r.s("fn"), RelayCallSigner.togetherPushFn)
                    XCTAssertEqual(RelayCallSigner.togetherPushDigestInput(inviteId: args[0] as! String), r.s("argDigestInput"))
                case "callToken":
                    XCTAssertEqual(r.s("fn"), RelayCallSigner.callTokenFn)
                    XCTAssertEqual(RelayCallSigner.callTokenDigestInput(callId: args[0] as! String), r.s("argDigestInput"))
                case "messageIds", "rowIds":
                    XCTAssertEqual((args[0] as! [String]).sorted().joined(separator: ","), r.s("argDigestInput"))
                default: break
                }
            }
            check(r, pairingId: ra.s("pairingId"), sessionKey: session, relayKey: unhex(ra.s("relayAuthKeyHex")))
        }
        // No secret yet: the args go out unsigned and unchanged.
        let unsigned = RelayCallSigner.signed(["a": 1], fn: "push.registerDeviceToken", pairingId: ra.s("pairingId"), role: "bond",
                                              argDigestInput: nil, secret: nil)
        XCTAssertEqual(unsigned.count, 1)
    }
}

// MARK: - Key-in-link pairing (branch pairing/key-in-link, not yet released)

final class KeyInLinkVectorTests: XCTestCase {
    func testCases() throws {
        let v = try Vectors.load("key-in-link-vectors.json")
        let session = unhex(v.s("sessionKeyHex"))
        XCTAssertEqual(KeyInLink.checkPayload(sessionKey: session), v.s("checkPayload"))
        XCTAssertEqual(KeyInLink.compareCheck(scanned: " \(v.s("checkPayload"))\n", sessionKey: session), .match)
        XCTAssertEqual(KeyInLink.compareCheck(scanned: "pinkypair-check:AAAAAAAAAAAAAAAAAAAAAA", sessionKey: session), .mismatch)
        let crypto = PinkyCrypto()
        for c in v.a("cases") {
            let name = c.s("name")
            let initPub = try XCTUnwrap(crypto.publicKey(from: unhex(c.d("initiator").s("privateKeyHex"))))
            let respPub = try XCTUnwrap(crypto.publicKey(from: unhex(c.d("responder").s("privateKeyHex"))))
            XCTAssertEqual(KeyInLink.base64URL(initPub), c.d("initiator").s("publicKeyBase64Url"), name)
            let token = unhex(c.s("tokenHex")), secret = unhex(c.s("inPersonSecretHex"))
            let frag = try XCTUnwrap(InviteKeyFragment(initiatorPublicKey: initPub, token: token, inPersonSecret: secret))
            XCTAssertEqual(frag.fragment, c.s("fragment"), name)
            XCTAssertEqual(frag.qrFragment, c.s("qrFragment"), name)
            XCTAssertEqual(KeyInLink.parseFragment(fromLink: c.s("inviteUrl"))?.inPersonSecret, nil, name)
            XCTAssertEqual(KeyInLink.parseFragment(fromLink: c.s("sharedLinkUrl")), frag.withoutInPersonSecret, name)
            XCTAssertEqual(KeyInLink.parseFragment(fromLink: c.s("qrUrl")), frag, name)
            let sid = c.s("sessionId")
            XCTAssertEqual(KeyInLink.keyProofMessage(sessionID: sid, initiatorPublicKey: initPub, responderPublicKey: respPub).map(hex),
                           c.s("keyProofMessageHex"), name)
            XCTAssertEqual(KeyInLink.keyProof(token: token, sessionID: sid, initiatorPublicKey: initPub, responderPublicKey: respPub),
                           c.s("keyProof"), name)
            XCTAssertEqual(KeyInLink.keyProof(token: token, sessionID: sid, initiatorPublicKey: respPub, responderPublicKey: initPub),
                           c.s("keyProofIfKeysSwapped"), name)
            // The decisions both apps make.
            XCTAssertEqual(KeyInLinkDecision.responder(fragment: frag, serverInitiatorKey: initPub, sessionID: sid, ownPublicKey: respPub),
                           .pairWithProof(keyProof: c.s("keyProof")), name)
            XCTAssertEqual(KeyInLinkDecision.responder(fragment: frag, serverInitiatorKey: respPub, sessionID: sid, ownPublicKey: respPub),
                           .keyMismatch, "server swapped her key: \(name)")
            XCTAssertEqual(KeyInLinkDecision.initiator(token: token, responderKeyProof: c.s("keyProof"), sessionID: sid,
                                                       ownPublicKey: initPub, responderPublicKey: respPub), .finalize(checked: true), name)
            XCTAssertEqual(KeyInLinkDecision.initiator(token: token, responderKeyProof: c.s("keyProof"), sessionID: sid,
                                                       ownPublicKey: initPub, responderPublicKey: initPub), .keyMismatch, "server swapped his key: \(name)")
            XCTAssertEqual(KeyInLinkDecision.initiator(token: token, responderKeyProof: nil, sessionID: sid,
                                                       ownPublicKey: initPub, responderPublicKey: respPub), .finalize(checked: false), "proof stripped: \(name)")
        }
        let fragments = v.d("fragments")
        for f in fragments.a("valid") {
            let label = f.optS("note") ?? f.s("input")
            let p = try XCTUnwrap(KeyInLink.parseFragment(f.s("input")), label)
            XCTAssertEqual(KeyInLink.base64URL(p.initiatorPublicKey), f.s("k"), label)
            XCTAssertEqual(KeyInLink.base64URL(p.token), f.s("t"), label)
            XCTAssertEqual(p.inPersonSecret.map(KeyInLink.base64URL), f.optS("s"), label)
        }
        for f in fragments.a("invalid") {
            XCTAssertNil(KeyInLink.parseFragment(f.s("input")), f.s("why"))
        }
    }
}

// MARK: - media_v2

final class MediaV2VectorTests: XCTestCase {
    func plaintext(_ c: [String: Any]) -> Data {
        c.optS("plaintextBase64").map(b64) ?? seeded(c.s("plaintextSeed"), c.int("plaintextLength"))
    }

    func testVectors() throws {
        let v = try Vectors.load("media-v2-vectors.json")
        XCTAssertEqual(v.s("aadAscii"), MediaV2Crypto.aadASCII)
        let list = v.a("vectors")
        XCTAssertEqual(list.count, 7)
        for c in list {
            let name = c.s("name"), key = b64(c.s("keyBase64")), chunk = c.int("chunkSize")
            let plain = plaintext(c)
            XCTAssertEqual(MediaV2Crypto.sha256Hex(plain), c.s("plaintextSha256"), name)
            let sealed = try MediaV2Crypto.encrypt(plain, key: key, chunkSize: chunk)
            XCTAssertEqual(Int64(sealed.count), c.i64("sealedLength"), name)
            XCTAssertEqual(MediaV2Crypto.sealedLength(c.i64("plaintextLength"), chunkSize: chunk), c.i64("sealedLength"), name)
            XCTAssertEqual(MediaV2Crypto.sha256Hex(sealed), c.s("sealedSha256"), name)
            if let s = c.optS("sealedBase64") { XCTAssertEqual(sealed.base64EncodedString(), s, name) }
            let opened = try MediaV2Crypto.decrypt(sealed, key: key, sizeBytes: c.i64("plaintextLength"), chunkSize: chunk,
                                                   expectedSHA256: c.s("plaintextSha256"))
            XCTAssertEqual(opened, plain, name)
        }
    }

    func testFileToFile() throws {
        let v = try Vectors.load("media-v2-vectors.json")
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("pinky-crypto-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        for (i, c) in v.a("vectors").enumerated() {
            let key = b64(c.s("keyBase64")), chunk = c.int("chunkSize")
            let src = dir.appendingPathComponent("p\(i)"), sealed = dir.appendingPathComponent("s\(i)"), out = dir.appendingPathComponent("o\(i)")
            try plaintext(c).write(to: src)
            let r = try MediaV2Crypto.encryptFile(key: key, input: src, output: sealed, chunkSize: chunk)
            XCTAssertEqual(try MediaV2Crypto.sha256Hex(fileAt: sealed), c.s("sealedSha256"))
            XCTAssertEqual(r.sha256Hex, c.s("plaintextSha256"))
            try MediaV2Crypto.decryptFile(key: key, sealed: sealed, output: out, sizeBytes: c.i64("plaintextLength"),
                                          chunkSize: chunk, expectedSHA256: c.s("plaintextSha256"))
            XCTAssertEqual(try MediaV2Crypto.sha256Hex(fileAt: out), c.s("plaintextSha256"))
        }
    }

    func testMustFail() throws {
        let v = try Vectors.load("media-v2-vectors.json")
        let list = v.a("mustFail")
        XCTAssertEqual(list.count, 4)
        for c in list {
            let key = b64(c.s("keyBase64")), sealed = b64(c.s("sealedBase64")), chunk = c.int("chunkSize")
            // The size the message would declare: the base vector's 1000 bytes.
            XCTAssertThrowsError(try MediaV2Crypto.decrypt(sealed, key: key, sizeBytes: 1000, chunkSize: chunk), c.s("name"))
            if let inferred = MediaV2Crypto.plainLength(sealedLength: Int64(sealed.count), chunkSize: chunk) {
                XCTAssertThrowsError(try MediaV2Crypto.decrypt(sealed, key: key, sizeBytes: inferred, chunkSize: chunk), c.s("name"))
            }
        }
    }
}
