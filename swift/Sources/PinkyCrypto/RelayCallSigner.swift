// SPDX-License-Identifier: Apache-2.0
//
// Copied from the iOS apps (`RelayCallSigner.swift`, main).
// Edit: the default `now` was the app's server-synchronised clock (`ServerClock.shared.now()`);
// here it is `Date()`. Callers that care about clock skew pass `now:` explicitly.

import Foundation

// BEGIN COPY swift-relaycallsigner
/// Proof-of-possession auth fields for one pairing-scoped server call, exactly as
/// the server verifies them (ts/src/relayAuth.ts):
///
/// `canonical = [fn, pairingId, role ?? "", argDigest ?? "", nonce, String(tsMillis)].joined("\n")`
/// → `{authTs: Double(ms), authNonce: UUID, authMac: Base64(HMAC-SHA256(relayAuthKey, canonical))}`
///
/// `argDigest` is the lowercase-hex SHA-256 the server computes over the call's
/// security-relevant args (pass the digest INPUT to `argDigestInput`), or nil.
///
/// Used by the push/presence calls that shipped UNSIGNED and are now "phased" on the
/// server (found in a security review): a device that signs once is held
/// to signing from then on, so every attempt must carry fresh fields — mutations mint
/// them per attempt via the client's mutation call.
public enum RelayCallSigner {

    /// The string the MAC covers. Exposed for tests.
    public static func canonical(fn: String, pairingId: String, role: String?, argDigest: String?,
                                 nonce: String, tsMillis: Int64) -> String {
        [fn, pairingId, role ?? "", argDigest ?? "", nonce, String(tsMillis)].joined(separator: "\n")
    }

    /// `args` plus fresh auth fields — or `args` unchanged when there is no pairing
    /// secret yet (the server then takes the unsigned legacy path, as before).
    public static func signed(_ args: [String: Any], fn: String, pairingId: String, role: String?,
                              argDigestInput: String?, secret: Data?,
                              now: Date = Date(), nonce: String = UUID().uuidString) -> [String: Any] {
        guard let secret, !pairingId.isEmpty else { return args }
        let crypto = PinkyCrypto()
        let tsMillis = Int64(now.timeIntervalSince1970 * 1000)
        let digest = argDigestInput.map { crypto.sha256Hex($0) }
        let message = canonical(fn: fn, pairingId: pairingId, role: role, argDigest: digest,
                                nonce: nonce, tsMillis: tsMillis)
        var merged = args
        // Double, not Int: the WebSocket path encodes Swift Int as the server's Int64,
        // which v.number() validators reject (the iOS relay client).
        merged["authTs"] = Double(tsMillis)
        merged["authNonce"] = nonce
        merged["authMac"] = crypto.relayAuthMAC(message: message, keyData: crypto.deriveRelayAuthKey(from: secret))
        return merged
    }

    /// Canonical fn for the call-token gate: `turnNode:getIceServers` →
    /// `livekit.rateLimitCallToken`. The name predates the SFU's
    /// removal; the server verifies this string. A build that signs it advertises
    /// `calls_token_auth_v1`, which holds its role to signing from then on.
    public static let callTokenFn = "livekit.getCallToken"

    /// argDigest input for ``callTokenFn``: "<callId>|audio" — the server binds every ICE
    /// fetch to callType "audio" (server module `turnNode`).
    public static func callTokenDigestInput(callId: String) -> String {
        "\(callId)|audio"
    }

    /// The Together call's ring (`push.sendTogetherPush {pairingId, senderRole, inviteId}`): canonical fn, and the digest
    /// input is the invite id itself (server: `sha256Hex(args.inviteId)`).
    public static let togetherPushFn = "push.sendTogetherPush"

    public static func togetherPushDigestInput(inviteId: String) -> String { inviteId }

    /// argDigest input for `push.registerDeviceToken`: "<platform>|<apns>|<voip>|<fcm>", "" for absent.
    public static func registrationDigestInput(platform: String, apnsToken: String?, voipToken: String?,
                                               fcmToken: String?) -> String {
        [platform, apnsToken ?? "", voipToken ?? "", fcmToken ?? ""].joined(separator: "|")
    }
}
// END COPY swift-relaycallsigner
