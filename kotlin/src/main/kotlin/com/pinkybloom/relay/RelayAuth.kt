// SPDX-License-Identifier: Apache-2.0
//
// Copied from the Android apps (`RelayAuth.kt`, main).
// No edits.
// BEGIN COPY kotlin-relayauth
package com.pinkybloom.relay

/**
 * Canonical-string builder + per-function arg digests for the relay
 * proof-of-possession auth scheme.
 *
 * Mirrors the iOS client (its relay client) and MUST stay in
 * sync with the server verifier `ts/src/relayAuth.ts` (`canonicalString` +
 * `argDigest`, relayAuth.ts:195). The MAC is
 * `Base64(HMAC-SHA256(relayAuthKey, canonical))` via [PinkyCrypto.relayAuthMAC];
 * on the wire `authTs` is a JSON number of milliseconds, `authNonce` an
 * uppercase UUID string.
 */
object RelayAuth {

    /**
     * The canonical string covered by the auth MAC:
     * `fn \n pairingId \n (role ?? "") \n (argDigest ?? "") \n nonce \n tsMillis`.
     * `fn` is the dotted form, e.g. `"relay.sendMessage"`.
     */
    fun canonical(
        fn: String,
        pairingId: String,
        role: String?,
        argDigest: String?,
        nonce: String,
        tsMillis: Long,
    ): String = listOf(fn, pairingId, role ?: "", argDigest ?: "", nonce, tsMillis.toString())
        .joinToString("\n")

    /** Arg digest for `relay.sendMessage`: `sha256Hex("<messageType>|<ciphertext>")`. */
    fun sendMessageArgDigest(messageType: String, ciphertext: String): String =
        PinkyCrypto.sha256Hex("$messageType|$ciphertext")

    /** Arg digest for `relay.markMessagesDelivered`: `sha256Hex(sorted ids joined by ",")`. */
    fun markMessagesDeliveredArgDigest(messageIds: List<String>): String =
        PinkyCrypto.sha256Hex(messageIds.sorted().joinToString(","))

    /** Arg digest for `relay.getRowStatus`: `sha256Hex(sorted row ids joined by ",")` (server module `relay`, Phase 1C). */
    fun rowIdsArgDigest(rowIds: List<String>): String =
        PinkyCrypto.sha256Hex(rowIds.sorted().joinToString(","))

    /** Arg digest for `relay.getMediaDownloadUrl` / `relay.registerMediaBlob`: `sha256Hex(storageId)`. */
    fun storageIdArgDigest(storageId: String): String =
        PinkyCrypto.sha256Hex(storageId)

    // ── Call log (server module `calls`) ────────────────────────────────────────

    /** `calls.markRinging` / `calls.getCall`: `sha256Hex(callId)`. */
    fun callIdArgDigest(callId: String): String = PinkyCrypto.sha256Hex(callId)

    /** `calls.reportOutcome`: `sha256Hex("<callId>|<event>")`. */
    fun reportOutcomeArgDigest(callId: String, event: String): String =
        PinkyCrypto.sha256Hex("$callId|$event")

    /** `calls.reportNotPlaced`: `sha256Hex("<callId>|<reason>")`. */
    fun reportNotPlacedArgDigest(callId: String, reason: String): String =
        PinkyCrypto.sha256Hex("$callId|$reason")

    /**
     * `calls.listCallLog` (since) / `calls.markMissedSeen` (upTo):
     * `sha256Hex(String(ms))`. The server stringifies a JS number; for an
     * integral millisecond value below 2^53 that is exactly the decimal digits,
     * which is why this takes a Long and the caller must SEND that same value
     * (as a Double on the wire, whose integral part is unchanged).
     */
    fun millisArgDigest(millis: Long): String = PinkyCrypto.sha256Hex(millis.toString())

    // ── media_v2 (server module `media`) ────────────────────────────────────────

    /** `media.startUpload`: `sha256Hex(String(sealedSize))` — the integer's decimal digits. */
    fun sealedSizeArgDigest(sealedSize: Long): String = PinkyCrypto.sha256Hex(sealedSize.toString())

    /** `media.presignParts`: `sha256Hex(objectKey + "|" + partNumbers.join(","))`, in the order sent. */
    fun presignPartsArgDigest(objectKey: String, partNumbers: List<Int>): String =
        PinkyCrypto.sha256Hex("$objectKey|${partNumbers.joinToString(",")}")

    /** `media.completeUpload` / `getDownloadUrl` / `confirmDownloaded`: `sha256Hex(objectKey)`. */
    fun objectKeyArgDigest(objectKey: String): String = PinkyCrypto.sha256Hex(objectKey)

    // ── push.* (server module `push`, phased auth) ───────────────────

    /** `push.registerDeviceToken`: `sha256Hex("<platform>|<apnsToken>|<voipToken>|<fcmToken>")`, absent = "". */
    fun registerDeviceTokenArgDigest(
        platform: String,
        apnsToken: String? = null,
        voipToken: String? = null,
        fcmToken: String? = null,
    ): String = PinkyCrypto.sha256Hex("$platform|${apnsToken ?: ""}|${voipToken ?: ""}|${fcmToken ?: ""}")

    /** `push.sendTaskPush`: `sha256Hex(kind)` — the server defaults a missing kind to "assigned". */
    fun taskKindArgDigest(kind: String): String = PinkyCrypto.sha256Hex(kind)

    /** `push.sendTogetherPush`: `sha256Hex(inviteId)`. */
    fun togetherInviteArgDigest(inviteId: String): String = PinkyCrypto.sha256Hex(inviteId)

    /** `push.setTaskPushOptIn`: `sha256Hex(enabled ? "1" : "0")`. */
    fun taskPushOptInArgDigest(enabled: Boolean): String = PinkyCrypto.sha256Hex(if (enabled) "1" else "0")

    /** `push.setCheckinSchedule`: `sha256Hex("<1|0>|<tz>|<dow>|<minute>|<quietStart>|<quietEnd>")`. */
    fun checkinScheduleArgDigest(enabled: Boolean, tz: String, dow: Int, minute: Int, quietStart: Int, quietEnd: Int): String =
        PinkyCrypto.sha256Hex("${if (enabled) "1" else "0"}|$tz|$dow|$minute|$quietStart|$quietEnd")

    /** `push.sendCallPush`:`sha256Hex("<callId>|<callType>")`. */
    fun callPushArgDigest(callId: String, callType: String): String = PinkyCrypto.sha256Hex("$callId|$callType")

    /**
     * The call-token gate ([com.pinkybloom.relay.auth.RelayFn.LIVEKIT_GET_CALL_TOKEN], sent as
     * `turnNode:getIceServers`): `sha256Hex("<callId>|audio")` — the server binds every ICE
     * fetch to callType "audio" (server module `turnNode`).
     */
    fun callTokenArgDigest(callId: String): String = PinkyCrypto.sha256Hex("$callId|audio")
}
// END COPY kotlin-relayauth
