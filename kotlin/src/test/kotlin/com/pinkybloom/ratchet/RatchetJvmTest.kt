// SPDX-License-Identifier: Apache-2.0
package com.pinkybloom.ratchet

import java.io.File
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test

/**
 * Runs [RatchetSmoke] against the HOST build of the Rust crate (rust/build-host.sh
 * builds it). Skipped, not failed, when that library is absent, so `./gradlew test`
 * without Rust stays green; the binding is still compiled.
 */
class RatchetJvmTest {
    @Before
    fun hostLibraryPresent() {
        val dir = File(System.getProperty("pinkyRatchet.hostLibDir") ?: "")
        val present = listOf("libpinky_ratchet.dylib", "libpinky_ratchet.so")
            .any { File(dir, it).exists() }
        assumeTrue("host libpinky_ratchet not built: run rust/build-host.sh", present)
    }

    @Test fun handshakeAndExchange() = RatchetSmoke.handshakeAndExchange()

    @Test fun lowOrderKeyRejected() = RatchetSmoke.lowOrderKeyRejected()
}
