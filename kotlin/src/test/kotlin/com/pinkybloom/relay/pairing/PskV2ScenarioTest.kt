// SPDX-License-Identifier: Apache-2.0
package com.pinkybloom.relay.pairing

import com.pinkybloom.relay.InteropFixtures.hexToBytes
import com.pinkybloom.relay.PinkyCrypto
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.Base64

/**
 * Runs every state-machine scenario of vectors/psk-v2-vectors.json with real crypto, with the
 * semantics of ts/tools/psk-v2-scenario.ts (the "scenarioFormat" block of the JSON).
 */
class PskV2ScenarioTest {

    private val vec: JSONObject by lazy { JSONObject(com.pinkybloom.relay.InteropFixtures.vector("psk-v2-vectors.json").readText()) }


    private fun JSONArray.objects(): List<JSONObject> = (0 until length()).map { getJSONObject(it) }

    private class Ctx(o: JSONObject) {
        val k = hexToBytes(o.getString("sessionKeyHex"))
        val pairingId = o.getString("pairingId")
        val ownRole = o.getString("ownRole")
        val partnerRole = o.getString("partnerRole")
        val secrets: Map<String, String> = o.getJSONObject("secrets").let { s -> s.keys().asSequence().associateWith { s.getString(it) } }
        fun nameOf(hex: String?): Any = if (hex == null) JSONObject.NULL else secrets.entries.firstOrNull { it.value == hex }?.key ?: "?"
    }

    private fun choice(ctx: Ctx, c: PskV2.SealChoice): String = when (c) {
        PskV2.SealChoice.V1 -> "v1"
        PskV2.SealChoice.Refuse -> "refuse"
        is PskV2.SealChoice.V2 -> "v2:${ctx.nameOf(c.s)}"
    }

    private fun stateOf(ctx: Ctx, r: PskV2.Record) = JSONObject()
        .put("active", ctx.nameOf(r.active?.s))
        .put("candidate", ctx.nameOf(r.candidate?.s))
        .put("previous", ctx.nameOf(r.previous))
        .put("send", r.send).put("lock", r.lock).put("rescan", r.rescan)
        .put("partnerStale", r.partnerStale).put("mismatch", r.mismatch)
        .put("status", PskV2.status(r).wire)

    /** Order-insensitive compare of JSON values (objects by key, arrays in order). */
    private fun same(a: Any?, b: Any?): Boolean = when {
        a is JSONObject && b is JSONObject -> a.keys().asSequence().toSet().let { ka ->
            ka == b.keys().asSequence().toSet() && ka.all { same(a.get(it), b.get(it)) }
        }
        a is JSONArray && b is JSONArray -> a.length() == b.length() && (0 until a.length()).all { same(a.get(it), b.get(it)) }
        a == null || a == JSONObject.NULL -> b == null || b == JSONObject.NULL
        else -> a == b
    }

    private fun run(ctx: Ctx, start: String, steps: List<JSONObject>): List<String> {
        var rec = if (start == "restored") PskV2.restoredRecord(ctx.pairingId) else PskV2.emptyRecord(ctx.pairingId)
        val errors = mutableListOf<String>()
        fun check(i: Int, step: JSONObject, got: Any) {
            val want = step.opt("expect")
            if (!same(want, got)) errors.add("step $i (${step.getString("op")}): want $want, got $got")
        }
        for ((i, step) in steps.withIndex()) {
            val now = step.optLong("now", 0L)
            when (step.getString("op")) {
                "store" -> rec = PskV2.storeSecret(
                    rec, ctx.secrets.getValue(step.getString("secret")),
                    PskV2.Origin.fromWire(step.getString("origin"))!!, now,
                )
                "qr" -> {
                    val (next, s) = PskV2.qrSecret(rec, now, ctx.secrets.getValue(step.getString("mint")))
                    rec = next
                    check(i, step, ctx.nameOf(s))
                }
                "forgetShown" -> rec = PskV2.forgetShown(rec)
                "sealContent" -> check(i, step, choice(ctx, PskV2.sealContent(rec)))
                "sealConfirm" -> check(i, step, choice(ctx, PskV2.sealConfirm(rec, ctx.secrets.getValue(step.getString("secret")))))
                "due" -> check(i, step, JSONArray(PskV2.confirmsDue(rec, step.getBoolean("caps")).map { ctx.nameOf(it) }))
                "markSent" -> rec = PskV2.markConfirmSent(rec, ctx.secrets.getValue(step.getString("secret")))
                "confirm" -> {
                    val mac = PskV2.confirmMac(ctx.k, hexToBytes(ctx.secrets.getValue(step.getString("secret"))), ctx.pairingId, ctx.partnerRole)
                    val (next, reply) = PskV2.onConfirm(rec, now) { s ->
                        PskV2.verifyConfirmMac(mac, ctx.k, hexToBytes(s), ctx.pairingId, ctx.partnerRole)
                    }
                    rec = next
                    check(i, step, ctx.nameOf(reply))
                }
                "batch" -> {
                    val got = JSONArray()
                    val rows = mutableListOf<PskV2.Received>()
                    for (row in step.getJSONArray("rows").objects()) {
                        val isConfirm = row.optString("kind") == "confirm"
                        val type = if (row.has("type")) row.getString("type") else if (isConfirm) "app_event" else "chat"
                        val plain = (
                            if (isConfirm) """{"kind":"psk_confirm","extra":{"v":"1","mac":"x"}}""" else """{"text":"hi"}"""
                            ).toByteArray(Charsets.UTF_8)
                        val sealRole = if (row.optString("sealRole") == "self") ctx.ownRole else ctx.partnerRole
                        val w = row.getString("wire")
                        val wire = if (w == "v1") {
                            Base64.getEncoder().encodeToString(PinkyCrypto.encrypt(plain, ctx.k)!!)
                        } else {
                            PskV2.seal(PskV2.messageKey(ctx.k, hexToBytes(ctx.secrets.getValue(w.removePrefix("v2:")))), type, sealRole, ctx.pairingId, plain)
                        }
                        val out = PskV2.openRow(
                            rec, ctx.k, wire, row.optString("presentAs").ifEmpty { type }, ctx.partnerRole,
                            { x -> Base64.getDecoder().decode(x).let { PinkyCrypto.decrypt(it, ctx.k) } },
                            PskV2::isConfirmPlaintext,
                        )
                        got.put(
                            when (out) {
                                is PskV2.RowOutcome.Accept -> "accept"
                                is PskV2.RowOutcome.Refuse -> "refuse"
                                is PskV2.RowOutcome.Drop -> "drop"
                            },
                        )
                        out.row?.let { rows.add(it) }
                    }
                    for (r in rows) rec = PskV2.afterRow(rec, r)
                    check(i, step, got)
                }
                "state" -> check(i, step, stateOf(ctx, rec))
                else -> errors.add("step $i: unknown op ${step.getString("op")}")
            }
        }
        return errors
    }

    @Test
    fun `every scenario matches the reference`() {
        val ctx = Ctx(vec.getJSONObject("context"))
        val scenarios = vec.getJSONArray("scenarios").objects()
        assertTrue(scenarios.size >= 13)
        val failures = scenarios.flatMap { sc ->
            run(ctx, sc.getString("start"), sc.getJSONArray("steps").objects()).map { "${sc.getString("name")}: $it" }
        }
        assertEquals(failures.joinToString("\n"), 0, failures.size)
    }

    @Test
    fun `the record survives its JSON round trip`() {
        val ctx = Ctx(vec.getJSONObject("context"))
        var rec = PskV2.storeSecret(PskV2.emptyRecord(ctx.pairingId), ctx.secrets.getValue("A"), PskV2.Origin.PAIRING, 5L)
        rec = PskV2.markConfirmSent(rec, ctx.secrets.getValue("A")).copy(send = true, lock = true, previous = ctx.secrets.getValue("C"))
        rec = PskV2.storeSecret(rec, ctx.secrets.getValue("B"), PskV2.Origin.SHOWN, 9L)
        assertEquals(rec, PskV2.Record.fromJson(rec.toJson()))
        // toString never carries a secret.
        assertTrue(ctx.secrets.values.none { rec.toString().contains(it) || rec.active.toString().contains(it) })
    }
}
