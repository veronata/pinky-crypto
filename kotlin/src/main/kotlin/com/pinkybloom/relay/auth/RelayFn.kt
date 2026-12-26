// SPDX-License-Identifier: Apache-2.0
//
// Copied from the Android apps (`auth/RelayFn.kt`, main).
// No edits.
// BEGIN COPY kotlin-relayfn
package com.pinkybloom.relay.auth

/**
 * Every relay function the clients call, encoding THE naming distinction in one
 * place: the wire path is COLONED (`"relay:sendMessage"` — what goes in the
 * HTTP `path` field / the WebSocket subscription name) while the auth canonical
 * uses the DOTTED form (`"relay.sendMessage"` — what the MAC covers, matching
 * the server verifier `ts/src/relayAuth.ts`).
 *
 * Per-function auth-arg policy (role / argDigest), from the server's relay module:
 *
 * | fn                       | role          | argDigest                          |
 * |--------------------------|---------------|------------------------------------|
 * | sendMessage              | senderRole    | sha256Hex("<type>|<ciphertext>")   |
 * | pollMessages             | receiverRole  | —                                  |
 * | getUndeliveredCount      | receiverRole  | —                                  |
 * | getUndeliveredMessages   | receiverRole  | —                                  |
 * | markMessagesDelivered    | —             | sha256Hex(sorted ids join ",")     |
 * | clearPairing             | —             | —                                  |
 * | getMessageById           | —             | —                                  |
 * | generateMediaUploadUrl   | —             | —                                  |
 * | registerMediaBlob        | senderRole    | sha256Hex(storageId)               |
 * | getMediaDownloadUrl      | —             | sha256Hex(storageId)               |
 * | getRowStatus             | own role      | sha256Hex(sorted rowIds join ",")  |
 *
 * The pairing-session functions and registerRelayAuthKey take no auth args
 * (they run before a shared secret / auth key exists).
 *
 * The call log (module `calls`)
 * uses the same scheme with `requireKey` — an unsigned call is refused:
 *
 * | fn                  | role            | argDigest                          |
 * |---------------------|-----------------|------------------------------------|
 * | calls.markRinging   | callee (me)     | sha256Hex(callId)                  |
 * | calls.reportOutcome | reporter (me)   | sha256Hex("<callId>|<event>")      |
 * | calls.getCall       | requester (me)  | sha256Hex(callId)                  |
 * | calls.listCallLog   | requester (me)  | sha256Hex(String(since))           |
 * | calls.markMissedSeen| callee (me)     | sha256Hex(String(upTo))            |
 *
 * Large files on R2 (module `media`, spec/CORE-SPEC.md §6)
 * — all signed, all requireKey, role = this app's own role:
 *
 * | fn                      | argDigest                                        |
 * |-------------------------|--------------------------------------------------|
 * | media.startUpload       | sha256Hex(String(sealedSize))                    |
 * | media.presignParts      | sha256Hex(objectKey + "|" + partNumbers.join(",")) |
 * | media.completeUpload    | sha256Hex(objectKey)                             |
 * | media.getDownloadUrl    | sha256Hex(objectKey)                             |
 * | media.confirmDownloaded | sha256Hex(objectKey)                             |
 *
 * See [com.pinkybloom.relay.RelayAuth] for the digest helpers.
 */
enum class RelayFn(val fnName: String, val module: String = MODULE_RELAY) {
    SEND_MESSAGE("sendMessage"),
    POLL_MESSAGES("pollMessages"),
    GET_UNDELIVERED_COUNT("getUndeliveredCount"),
    GET_UNDELIVERED_MESSAGES("getUndeliveredMessages"),
    MARK_MESSAGES_DELIVERED("markMessagesDelivered"),
    CLEAR_PAIRING("clearPairing"),
    GET_MESSAGE_BY_ID("getMessageById"),
    GENERATE_MEDIA_UPLOAD_URL("generateMediaUploadUrl"),
    REGISTER_MEDIA_BLOB("registerMediaBlob"),
    GET_MEDIA_DOWNLOAD_URL("getMediaDownloadUrl"),

    /**
     * Phase 1C: what became of MY relay rows (pending / delivered / expired).
     * Role = my own role, argDigest = sha256Hex(sorted rowIds joined by ",").
     * Absent from a deployment before the Phase 1C server — callers treat
     * "Could not find public function" as "not available yet".
     */
    GET_ROW_STATUS("getRowStatus"),

    // Unauthenticated (pre-pairing) functions — wire path only, never MACed.
    CREATE_PAIRING_SESSION("createPairingSession"),
    COMPLETE_PAIRING_SESSION("completePairingSession"),
    GET_PAIRING_SESSION("getPairingSession"),
    GET_PAIRING_SESSION_BY_SHORT_CODE("getPairingSessionByShortCode"),

    /**
     * Rate-limited replacement for [GET_PAIRING_SESSION_BY_SHORT_CODE].
     * A short code is the only secret guarding an in-flight pairing and a hit
     * returns the initiator's public key, so the lookup must be metered —
     * especially now that codes live 72h for partners in other time zones.
     */
    REDEEM_PAIRING_SHORT_CODE("redeemPairingShortCode"),
    REGISTER_RELAY_AUTH_KEY("registerRelayAuthKey"),

    /** Her push token for "he connected", held by the server only while the invite is live. */
    REGISTER_INVITE_PUSH("registerInvitePush"),

    /** She abandoned the invite: the server deletes the uncompleted session (QA BLA-017). */
    CANCEL_PAIRING_SESSION("cancelPairingSession"),

    // ── Call log (server module `calls`) — all signed, all requireKey ─────────────

    /** The callee's phone presented the ring ("Calling…" → "Ringing…" on the caller). */
    CALLS_MARK_RINGING("markRinging", MODULE_CALLS),

    /** answered / declined / ended / cancelled / timeout / failed. */
    CALLS_REPORT_OUTCOME("reportOutcome", MODULE_CALLS),

    /** One call's live state, polled by the caller during an outgoing ring. */
    CALLS_GET_CALL("getCall", MODULE_CALLS),

    /** Call history since a time — the reconnect sync. */
    CALLS_LIST_CALL_LOG("listCallLog", MODULE_CALLS),

    /** The callee saw the missed calls up to a time (drives the push's count). */
    CALLS_MARK_MISSED_SEEN("markMissedSeen", MODULE_CALLS),

    /** The caller's phone gave up before anything rang: why, for the server's count. */
    CALLS_REPORT_NOT_PLACED("reportNotPlaced", MODULE_CALLS),

    // ── media_v2 on R2 (server module `media`) — all signed, all requireKey ──────

    /** Action: auth, size, quota → `{objectKey, partSize, partCount, partUrls[]}`. */
    MEDIA_START_UPLOAD("startUpload", MODULE_MEDIA),

    /** Mutation: fresh part URLs for a resumed upload. */
    MEDIA_PRESIGN_PARTS("presignParts", MODULE_MEDIA),

    /** Action: stitch the parts; idempotent once the object is ready. */
    MEDIA_COMPLETE_UPLOAD("completeUpload", MODULE_MEDIA),

    /** Query: `{url, sealedSize}` | `{url: null, expired: true}` | null (not ready / unknown). */
    MEDIA_GET_DOWNLOAD_URL("getDownloadUrl", MODULE_MEDIA),

    /** Mutation, recipient only: the file is safely here — delete the object. */
    MEDIA_CONFIRM_DOWNLOADED("confirmDownloaded", MODULE_MEDIA),

    // ── Phased auth: push.* / presence.* ──────
    //
    // Every build before this one calls these UNSIGNED, so the server accepts
    // both (ts/src/relayAuth.ts "Phased auth"). Once a device's
    // registerDeviceToken arrives signed, the server refuses unsigned calls made
    // in that role's name. Digests (server push module):
    //   registerDeviceToken       role = own, sha256Hex("<platform>|<apns>|<voip>|<fcm>")
    //   sendTaskPush              role = senderRole, sha256Hex(kind)
    //   sendTogetherPush          role = senderRole, sha256Hex(inviteId)
    //   sendCallPush              role = callerRole, sha256Hex("<callId>|<callType>")
    //   sendCallCancelPush        role = callerRole, sha256Hex(callId)
    //   getPartnerCallCapabilities role = own, —
    //   presence.getPartnerPresence role = myRole, —

    PUSH_REGISTER_DEVICE_TOKEN("registerDeviceToken", MODULE_PUSH),
    PUSH_SEND_TASK_PUSH("sendTaskPush", MODULE_PUSH),

    /** The Together-call ring (TOGETHER-CALL.md section 7): role = senderRole, argDigest = sha256Hex(inviteId). */
    PUSH_SEND_TOGETHER_PUSH("sendTogetherPush", MODULE_PUSH),

    /** The receiver's "a task was added for me" opt-in: role = own, sha256Hex(enabled ? "1" : "0"). */
    PUSH_SET_TASK_PUSH_OPT_IN("setTaskPushOptIn", MODULE_PUSH),
    /** The weekly check-in schedule: role = own, sha256Hex("<1|0>|<tz>|<dow>|<minute>|<quietStart>|<quietEnd>"). */
    PUSH_SET_CHECKIN_SCHEDULE("setCheckinSchedule", MODULE_PUSH),
    PUSH_SEND_CALL_PUSH("sendCallPush", MODULE_PUSH),
    PUSH_SEND_CALL_CANCEL_PUSH("sendCallCancelPush", MODULE_PUSH),
    PUSH_GET_PARTNER_CALL_CAPABILITIES("getPartnerCallCapabilities", MODULE_PUSH),
    PRESENCE_GET_PARTNER_PRESENCE("getPartnerPresence", MODULE_PRESENCE),

    /**
     * The call-token gate: canonical "livekit.getCallToken",
     * role = own, argDigest = [com.pinkybloom.relay.RelayAuth.callTokenArgDigest]. MAC only —
     * the WIRE path is `turnNode:getIceServers` (its action runs this gate); the name predates
     * the SFU's removal. Phased on the server like push; a build that signs it advertises
     * `calls_token_auth_v1`.
     */
    LIVEKIT_GET_CALL_TOKEN("getCallToken", MODULE_LIVEKIT),
    ;

    /** Coloned form for the HTTP `path` field / WS subscription name. */
    val wirePath: String get() = "$module:$fnName"

    /** Dotted form covered by the auth MAC canonical string. */
    val canonicalName: String get() = "$module.$fnName"
}

private const val MODULE_RELAY = "relay"
private const val MODULE_CALLS = "calls"
private const val MODULE_MEDIA = "media"
private const val MODULE_PUSH = "push"
private const val MODULE_PRESENCE = "presence"
private const val MODULE_LIVEKIT = "livekit"
// END COPY kotlin-relayfn
