// SPDX-License-Identifier: Apache-2.0
//
// The call fingerprint check, copied from the iOS apps (`CallSignal.swift`, main): `verifyFingerprint` and
// `fingerprintFromSDP`, unedited (between the COPY markers).
//
// The `CallSignal` struct above the markers is NOT a copy: the app's struct also carries
// ICE candidates, call type, caller name, timestamps and its JSON codec, none of which the
// check reads. This one keeps only the fields the check reads, with the app's names. On the
// wire (inside the encrypted `call_signal` relay message) the JSON keys are
// `callId`, `sdp`, `dtlsFingerprint`, `fingerprintMac`, `senderRole`.

import Foundation

public struct CallSignal: Equatable, Sendable {
    /// The description kinds call frame negotiation reads (the app's enum has more: ICE, bye, ...).
    public enum Kind: String, Sendable { case offer, answer }

    public let callID: String
    public let sdp: String?
    public let dtlsFingerprint: String?
    public let fingerprintMAC: String?
    public let senderRole: String

    public init(callID: String, sdp: String?, dtlsFingerprint: String?, fingerprintMAC: String?, senderRole: String) {
        self.callID = callID
        self.sdp = sdp
        self.dtlsFingerprint = dtlsFingerprint
        self.fingerprintMAC = fingerprintMAC
        self.senderRole = senderRole
    }
}

extension CallSignal {
// BEGIN COPY swift-callfingerprint
    /// Verify that an offer/answer really came from the holder of the pairing
    /// secret — the single check standing between us and a signalling MITM.
    ///
    /// Three things have to hold, and all three live here rather than at the
    /// call site so none of them can be forgotten:
    ///
    /// 1. **The MAC verifies.** Binds the fingerprint to the pairing secret and
    ///    to this `callId` and sender role, so a captured signal cannot be
    ///    replayed into another call or another couple.
    /// 2. **The SDP carries that exact fingerprint.** This is the one that
    ///    matters and the one this code originally missed: the MAC covers a
    ///    standalone JSON field, but WebRTC pins DTLS to the fingerprint inside
    ///    the SDP. Authenticating one and installing the other is not
    ///    authentication at all — an attacker who can rewrite signalling keeps
    ///    the genuine `dtlsFingerprint`/`fingerprintMac` pair, swaps in their
    ///    own SDP, and the handshake completes against THEIR certificate while
    ///    this function returns true.
    /// 3. **The sender is not us.** A reflected signal is byte-identical to one
    ///    we sent, so its MAC verifies. Only the role tells them apart.
    ///
    /// Fails closed throughout: a missing fingerprint, MAC or SDP fingerprint is
    /// a failure, never "no authentication requested".
    ///
    /// - Parameter ownRole: this device's role, to reject reflections.
    public static func verifyFingerprint(_ signal: CallSignal, sessionKey: Data,
                                         ownRole: String) -> Bool {
        guard let fingerprint = signal.dtlsFingerprint,
              let mac = signal.fingerprintMAC else { return false }

        // A signal claiming to come from us is either a reflection or a forgery.
        guard signal.senderRole != ownRole else { return false }

        guard PinkyCrypto().verifyCallKeyExchangeMAC(
            mac,
            publicValue: Data(fingerprint.utf8),
            callID: signal.callID,
            role: signal.senderRole,
            sharedSecret: sessionKey
        ) else { return false }

        // Bind the authenticated fingerprint to the description we are about to
        // install. SDP fingerprints are conventionally uppercase hex but the
        // grammar does not require it, so compare case-insensitively.
        guard let sdp = signal.sdp,
              let sdpFingerprint = fingerprintFromSDP(sdp),
              sdpFingerprint.caseInsensitiveCompare(fingerprint) == .orderedSame
        else { return false }

        return true
    }

    /// Extract the SHA-256 DTLS fingerprint from an SDP blob.
    public static func fingerprintFromSDP(_ sdp: String) -> String? {
        for rawLine in sdp.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard line.lowercased().hasPrefix("a=fingerprint:sha-256 ") else { continue }
            let value = String(line.dropFirst("a=fingerprint:sha-256 ".count))
                .trimmingCharacters(in: .whitespaces)
            return value.isEmpty ? nil : value
        }
        return nil
    }
// END COPY swift-callfingerprint
}
