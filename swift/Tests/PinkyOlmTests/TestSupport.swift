// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest
@testable import PinkyOlm

/// Stand-in for the outer layer. Seals as "o|type|base64" so a row cannot be relabelled to another
/// type through the outer layer itself (like psk_v2's AAD); the inner type binding is tested by
/// handing `open(rows:)` relabelled bytes directly.
final class FakeOuter: OlmOuterSeal, @unchecked Sendable {
    let lock = NSLock()
    var k: Data
    var k2: Data?
    /// The pair is on the in-person key: bind with K2, accept only K2.
    var on = false
    var notNow = false

    init(k: Data, k2: Data? = nil) { self.k = k; self.k2 = k2 }

    func seal(type: String, plaintext: Data) -> String? {
        lock.lock(); defer { lock.unlock() }
        if notNow { return nil }
        return "o|\(type)|\(plaintext.base64EncodedString())"
    }

    func open(type: String, ciphertext: String) -> OlmOuterOpened {
        let p = ciphertext.split(separator: "|", omittingEmptySubsequences: false)
        guard p.count == 3, p[0] == "o", p[1] == type, let d = Data(base64Encoded: String(p[2])) else { return .failed }
        return .opened(d)
    }

    func bindingKey() -> OlmBindingKey? {
        lock.lock(); defer { lock.unlock() }
        if on, let k2 { return OlmBindingKey(tier: .k2, key: k2) }
        return OlmBindingKey(tier: .k, key: k)
    }

    func acceptedBindingKeys() -> [OlmBindingKey] {
        lock.lock(); defer { lock.unlock() }
        if on, let k2 { return [OlmBindingKey(tier: .k2, key: k2)] }
        var keys = [OlmBindingKey(tier: .k, key: k)]
        if let k2 { keys.append(OlmBindingKey(tier: .k2, key: k2)) }
        return keys
    }
}

extension MemoryOlmStore {
    /// Put a record as-is (vectors, "lost session" setups).
    func put(_ r: OlmRecord) { try? save(r) }
}

/// One phone: its channel, store and outer layer.
final class Phone {
    let role: OlmRole
    var store: MemoryOlmStore
    let outer: FakeOuter
    var channel: OlmChannel
    let pairingId: String
    var clock: Int64

    init(_ role: OlmRole, pairingId: String = "pair-1", k: Data, k2: Data? = nil, clock: Int64 = 1_000) throws {
        self.role = role
        self.pairingId = pairingId
        store = MemoryOlmStore()
        outer = FakeOuter(k: k, k2: k2)
        self.clock = clock
        let c = clock
        channel = try OlmChannel(pairingId: pairingId, role: role, store: store, outer: outer, now: { c })
    }

    /// Reopen from the same store (an app restart).
    func restart() throws {
        let c = clock
        channel = try OlmChannel(pairingId: pairingId, role: role, store: store, outer: outer, now: { c })
    }

    /// A reinstall / new phone: all Olm state gone.
    func reinstall(clock newClock: Int64) throws {
        store = MemoryOlmStore()
        clock = newClock
        try restart()
    }
}

/// An in-memory relay between two phones. Rows are delivered in the order given to `deliver`.
final class Relay {
    var toBloom: [OlmSealedRow] = []
    var toBond: [OlmSealedRow] = []
    var at: Double = 0
    var n = 0

    func post(from: Phone, type: String, sealed: String) {
        at += 1; n += 1
        let row = OlmSealedRow(id: "r\(n)", type: type, ciphertext: sealed, at: at)
        if from.role == .bloom { toBond.append(row) } else { toBloom.append(row) }
    }

    @discardableResult
    func send(_ from: Phone, type: String, _ plaintext: Data) -> OlmSealResult {
        let r = from.channel.seal(type: type, plaintext: plaintext)
        if case .sealed(let s) = r { post(from: from, type: type, sealed: s) }
        return r
    }

    @discardableResult
    func sendText(_ from: Phone, _ text: String) -> OlmSealResult {
        send(from, type: "chat", Data(text.utf8))
    }

    /// Queue every owed control event through the phone's outbox path (seal as app_event).
    func flushControl(_ p: Phone) {
        for c in p.channel.takeControl() {
            send(p, type: "app_event", c.json(eventID: "e\(n)", timestamp: 1))
        }
    }

    func take(for p: Phone) -> [OlmSealedRow] {
        if p.role == .bloom { defer { toBloom = [] }; return toBloom }
        defer { toBond = [] }
        return toBond
    }

    @discardableResult
    func deliver(_ p: Phone) -> [OlmOpenResult] {
        p.channel.open(sealed: take(for: p))
    }

    /// Exchange control traffic until neither phone owes anything.
    func settle(_ a: Phone, _ b: Phone, rounds: Int = 8) {
        for _ in 0..<rounds {
            flushControl(a); flushControl(b)
            if toBloom.isEmpty && toBond.isEmpty { return }
            deliver(a); deliver(b)
        }
    }
}

let kTest = Data(repeating: 0x4B, count: 32)
let k2Test = Data(repeating: 0x32, count: 32)

func texts(_ results: [OlmOpenResult]) -> [String] {
    results.compactMap { if case .content(let d) = $0 { return String(decoding: d, as: UTF8.self) } else { return nil } }
}

/// A paired couple with a live session (both directions used once).
func pairedCouple(k2: Data? = nil) throws -> (Phone, Phone, Relay) {
    let bloom = try Phone(.bloom, k: kTest, k2: k2)
    let bond = try Phone(.bond, k: kTest, k2: k2)
    let relay = Relay()
    bloom.channel.partnerCapabilities([OlmWire.capability])
    bond.channel.partnerCapabilities([OlmWire.capability])
    relay.settle(bloom, bond)
    XCTAssertEqual(texts(relay.deliver(bond)), [])
    relay.sendText(bond, "hi")
    XCTAssertEqual(texts(relay.deliver(bloom)), ["hi"])
    return (bloom, bond, relay)
}
