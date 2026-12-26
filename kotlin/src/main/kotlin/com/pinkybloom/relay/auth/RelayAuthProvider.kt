// SPDX-License-Identifier: Apache-2.0
//
// From the Android apps (`auth/RelayAuthProvider.kt`, main): `authArgsFor` only, unedited
// (between the COPY markers). The class around it is NOT a copy: the app's provider also reads
// the pairing state from its encrypted on-device store (`SecretStore`) and takes its clock
// from the server-synchronised `ServerClock`; here the clock and the nonce source are plain
// constructor parameters so tests can pin them.
package com.pinkybloom.relay.auth

import com.pinkybloom.relay.PinkyCrypto
import com.pinkybloom.relay.RelayAuth
import java.util.Locale
import java.util.UUID

class RelayAuthProvider(
    private val now: () -> Long = System::currentTimeMillis,
    private val nonceGenerator: () -> String = {
        UUID.randomUUID().toString().uppercase(Locale.ROOT)
    },
) {
    /**
// BEGIN COPY kotlin-authargsfor
     * Auth args from explicit material — for calls that must stay signable
     * AFTER the pairing secrets are wiped (the pending clearPairing retry
     * keeps only the pairingId + the derived relay-auth key). Mints a fresh
     * ts/nonce/MAC on every invocation, so per-attempt re-signing works.
     */
    fun authArgsFor(
        pairingId: String,
        authKey: ByteArray,
        fn: RelayFn,
        role: String?,
        argDigest: String? = null,
    ): Map<String, Any> {
        val tsMillis = now()
        val nonce = nonceGenerator()
        val canonical = RelayAuth.canonical(
            fn = fn.canonicalName,
            pairingId = pairingId,
            role = role,
            argDigest = argDigest,
            nonce = nonce,
            tsMillis = tsMillis,
        )
        return mapOf(
            // Double, not Long: a Long would ride the server client SDK's
            // WebSocket path as Int64 ({"$integer":…}), which the server's
            // v.number() validators reject — the exact iOS launch bug
            // (the iOS relay client's authTs). The MAC still covers the
            // integer decimal string, matching the server's String(ts).
            "authTs" to tsMillis.toDouble(),
            "authNonce" to nonce,
            "authMac" to PinkyCrypto.relayAuthMAC(canonical, authKey),
        )
    }
// END COPY kotlin-authargsfor
}
