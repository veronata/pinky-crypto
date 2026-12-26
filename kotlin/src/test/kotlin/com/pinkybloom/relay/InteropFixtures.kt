// SPDX-License-Identifier: Apache-2.0
package com.pinkybloom.relay

import java.io.File

/** Test helpers shared by the psk_v2 and call-frame vector tests. */
object InteropFixtures {
    /** A file in ../vectors (the build passes its path as `pinky.vectors`). */
    fun vector(name: String): File = File(System.getProperty("pinky.vectors") ?: "../vectors", name)

    fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    fun bytesToHex(bytes: ByteArray): String = bytes.joinToString("") { String.format("%02x", it) }
}
