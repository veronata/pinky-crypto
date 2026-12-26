// SPDX-License-Identifier: Apache-2.0
//
// The call fingerprint check, from the Android apps (`CallSignalEnvelope.kt`, main): `CallSignal.verifyFingerprint` and
// `CallSignal.fingerprintFromSdp`, unedited (between the COPY markers).
//
// The `CallSignal` class around them is NOT a copy: the app's data class also carries ICE
// candidates, call type, caller name, a timestamp and its JSON codec, none of which the check
// reads. This one keeps only the fields the check reads, with the app's names.
package com.pinkybloom.relay

data class CallSignal(
    val callId: String,
    val sdp: String? = null,
    val dtlsFingerprint: String? = null,
    val fingerprintMac: String? = null,
    val senderRole: String,
) {
    /** The description kinds call frame negotiation reads (the app's enum has more: ICE, bye, ...). */
    enum class Kind { OFFER, ANSWER }

    companion object {
        /**
// BEGIN COPY kotlin-callfingerprint
         * Verify that an OFFER/ANSWER really came from the holder of the pairing
         * secret — the single check standing between us and a signalling MITM.
         *
         * Three things have to hold, and all three live here rather than at the
         * call site so none of them can be forgotten:
         *
         * 1. **The MAC verifies.** Binds the fingerprint to the pairing secret
         *    and to this callId and sender role, so a captured signal cannot be
         *    replayed into another call or another couple.
         * 2. **The SDP carries that exact fingerprint.** This is the one that
         *    matters and the one this code originally missed: the MAC covers a
         *    standalone JSON field, but WebRTC pins DTLS to the fingerprint
         *    inside the SDP. Authenticating one and installing the other is not
         *    authentication at all — an attacker who can rewrite signalling
         *    keeps the genuine fingerprint/MAC pair, swaps in their own SDP,
         *    and the handshake completes against THEIR certificate while this
         *    function returns true.
         * 3. **The sender is not us.** A reflected signal is byte-identical to
         *    one we sent, so its MAC verifies. Only the role tells them apart.
         *
         * Fails closed throughout: a missing fingerprint, MAC or SDP fingerprint
         * is a failure, never "no authentication requested".
         *
         * @param ownRole this device's role, to reject reflections.
         */
        fun verifyFingerprint(signal: CallSignal, sessionKey: ByteArray, ownRole: String): Boolean {
            val fp = signal.dtlsFingerprint ?: return false
            val mac = signal.fingerprintMac ?: return false

            // A signal claiming to come from us is either a reflection or a forgery.
            if (signal.senderRole == ownRole) return false

            val macOk = PinkyCrypto.verifyCallKeyExchangeMac(
                mac = mac,
                publicValue = fp.toByteArray(Charsets.UTF_8),
                callId = signal.callId,
                role = signal.senderRole,
                sessionKey = sessionKey,
            )
            if (!macOk) return false

            // Bind the authenticated fingerprint to the description we are about
            // to install. SDP fingerprints are conventionally uppercase hex but
            // the grammar does not require it, so compare case-insensitively.
            val sdp = signal.sdp ?: return false
            val sdpFingerprint = fingerprintFromSdp(sdp) ?: return false
            return sdpFingerprint.equals(fp, ignoreCase = true)
        }

        private const val SDP_FINGERPRINT_PREFIX = "a=fingerprint:sha-256 "

        /** Extract the SHA-256 DTLS fingerprint from an SDP blob. */
        fun fingerprintFromSdp(sdp: String): String? =
            sdp.lineSequence()
                .map { it.trim() }
                .firstOrNull { it.startsWith(SDP_FINGERPRINT_PREFIX, ignoreCase = true) }
                // Drop the prefix by length: substringAfter is case-sensitive and returned the
                // whole line for "a=Fingerprint:", unlike iOS (found by the shared vectors).
                ?.substring(SDP_FINGERPRINT_PREFIX.length)
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
// END COPY kotlin-callfingerprint
    }
}
