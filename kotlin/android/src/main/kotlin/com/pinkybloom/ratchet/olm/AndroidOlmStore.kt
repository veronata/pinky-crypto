// SPDX-License-Identifier: Apache-2.0
//
// The Android-only part of OlmStore.kt: the real Keystore calls and the store the apps use. It needs
// the Android SDK, so the JVM build in kotlin/ does not compile it; the Android apps carry it in the
// same file as the rest of OlmStore.kt.
package com.pinkybloom.ratchet.olm

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** The real Android Keystore: AES-256-GCM, non-exportable. */
object AndroidAesKeyStore : AesKeyStore {
    private fun ks(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun entry(alias: String): SecretKey? = (ks().getEntry(alias, null) as? KeyStore.SecretKeyEntry)?.secretKey

    override fun contains(alias: String): Boolean = ks().containsAlias(alias)

    override fun generate(alias: String): SecretKey {
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }
}

/**
 * The store the apps use: `noBackupFilesDir`, which Auto Backup and device transfer never copy
 * (and both apps' backup rules are include-only on top), sealed with a Keystore key.
 */
fun FileOlmStore.Companion.forApp(context: Context): FileOlmStore =
    FileOlmStore(File(context.noBackupFilesDir, FileOlmStore.DIR), KeystoreStateCipher(keys = AndroidAesKeyStore))
