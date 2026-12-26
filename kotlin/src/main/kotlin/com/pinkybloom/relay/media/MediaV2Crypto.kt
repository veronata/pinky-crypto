// SPDX-License-Identifier: Apache-2.0
//
// Copied from the Android apps (`media/MediaV2Crypto.kt`, main).
// No edits.
// BEGIN COPY kotlin-mediav2
package com.pinkybloom.relay.media

import java.io.EOFException
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * The media_v2 file format — spec/CORE-SPEC.md §6 §1, byte for
 * byte with the Node reference (tools/media-v2/reference.mjs) and iOS
 * (CryptoKit). Tests: MediaV2CryptoVectorTest runs every shared vector.
 *
 * - a fresh random 256-bit key PER FILE (it travels only inside the encrypted
 *   `media_chat` message, so the server never sees it);
 * - the plaintext in chunks of `chunkSize` bytes (senders: 1 MiB), an empty
 *   file being one empty chunk;
 * - each chunk sealed with AES-256-GCM, 16-byte tag, AAD `pinky-media-v2`,
 *   nonce = 8-byte big-endian chunk index ‖ 00 00 00 ‖ final flag;
 * - the object is the sealed chunks back to back, no header.
 *
 * Everything here is FILE → FILE (or stream → stream), one chunk at a time:
 * a 2 GB video never lands in memory. Callers run it off the main thread.
 */
object MediaV2Crypto {
    const val AAD_ASCII = "pinky-media-v2"
    private val AAD = AAD_ASCII.toByteArray(Charsets.US_ASCII)
    const val TAG_BYTES = 16
    const val KEY_BYTES = 32
    /** What senders use. */
    const val DEFAULT_CHUNK = 1024 * 1024
    /** What receivers accept from a message (MEDIA-V2.md §1). */
    const val MIN_CHUNK = 64
    const val MAX_CHUNK = 16 * 1024 * 1024

    /** Largest plaintext a couple can send — the server's media policy `MAX_FILE_BYTES` (2 GiB). */
    const val MAX_FILE_BYTES: Long = 2L * 1024 * 1024 * 1024

    private val random = SecureRandom()

    fun newFileKey(): ByteArray = ByteArray(KEY_BYTES).also { random.nextBytes(it) }

    fun isValidChunkSize(chunkSize: Int): Boolean = chunkSize in MIN_CHUNK..MAX_CHUNK

    /** 12-byte nonce: 8-byte big-endian chunk index, three zero bytes, the final flag. */
    fun nonceFor(index: Long, isFinal: Boolean): ByteArray {
        require(index >= 0)
        val n = ByteArray(12)
        for (i in 0 until 8) n[i] = (index ushr (56 - 8 * i)).toByte()
        n[11] = if (isFinal) 1 else 0
        return n
    }

    /** `n = max(1, ceil(len / chunkSize))`. */
    fun chunkCount(plainLength: Long, chunkSize: Int): Long {
        require(plainLength >= 0 && chunkSize > 0)
        return if (plainLength == 0L) 1 else (plainLength + chunkSize - 1) / chunkSize
    }

    /** The object's size for a plaintext of [plainLength] bytes: `len + 16·n`. */
    fun sealedLength(plainLength: Long, chunkSize: Int = DEFAULT_CHUNK): Long =
        plainLength + TAG_BYTES.toLong() * chunkCount(plainLength, chunkSize)

    /**
     * The plaintext length an object of [sealedLength] bytes must hold, or null
     * when no plaintext seals to that size (a final chunk shorter than its tag).
     */
    fun plainLengthOf(sealedLength: Long, chunkSize: Int): Long? {
        if (sealedLength < TAG_BYTES || chunkSize <= 0) return null
        val stride = chunkSize.toLong() + TAG_BYTES
        val full = sealedLength / stride
        val rest = sealedLength % stride
        val plain = when {
            rest == 0L -> full * chunkSize
            rest < TAG_BYTES -> return null
            else -> full * chunkSize + (rest - TAG_BYTES)
        }
        return plain.takeIf { sealedLength(it, chunkSize) == sealedLength }
    }

    /** What sealing a file produced. */
    data class Sealed(val sizeBytes: Long, val sealedBytes: Long, val sha256Hex: String)

    /** Any reason a sealed object is refused: wrong length, a chunk that does not open, a hash mismatch. */
    class MediaIntegrityException(message: String, cause: Throwable? = null) : IOException(message, cause)

    /** The plaintext grew past [MAX_FILE_BYTES] while it was being sealed — nothing can send it. */
    class FileTooLargeException : IOException("file is larger than media_v2 allows")

    /**
     * Seal [input] into [output] (overwritten). The final chunk is decided by
     * what the file actually holds, not by a length read beforehand — a file
     * that changed while it was being read still seals to a well-formed object.
     * [checkActive] runs between chunks (throw to cancel); [onProgress] gets the
     * plaintext bytes sealed so far.
     */
    fun encryptFile(
        key: ByteArray,
        input: File,
        output: File,
        chunkSize: Int = DEFAULT_CHUNK,
        checkActive: () -> Unit = {},
        onProgress: (Long) -> Unit = {},
    ): Sealed = FileInputStream(input).use { ins ->
        FileOutputStream(output).use { outs ->
            encrypt(key, ins, outs, chunkSize, checkActive, onProgress).also { outs.fd.sync() }
        }
    }

    /** Stream form of [encryptFile]. At most two chunks in memory. */
    fun encrypt(
        key: ByteArray,
        input: InputStream,
        output: OutputStream,
        chunkSize: Int = DEFAULT_CHUNK,
        checkActive: () -> Unit = {},
        onProgress: (Long) -> Unit = {},
    ): Sealed {
        require(key.size == KEY_BYTES) { "media_v2 key must be 32 bytes" }
        require(isValidChunkSize(chunkSize)) { "chunk size out of range" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val keySpec = SecretKeySpec(key, "AES")
        val digest = MessageDigest.getInstance("SHA-256")
        var current = ByteArray(chunkSize)
        var next = ByteArray(chunkSize)
        val sealed = ByteArray(chunkSize + TAG_BYTES)
        var curLen = readFully(input, current)
        var index = 0L
        var plainTotal = 0L
        var sealedTotal = 0L
        while (true) {
            checkActive()
            // Look ahead one chunk: the only reliable way to know this one is last.
            val nextLen = if (curLen == chunkSize) readFully(input, next) else 0
            val isFinal = nextLen == 0
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(TAG_BYTES * 8, nonceFor(index, isFinal)))
            cipher.updateAAD(AAD)
            val n = cipher.doFinal(current, 0, curLen, sealed, 0)
            output.write(sealed, 0, n)
            digest.update(current, 0, curLen)
            plainTotal += curLen
            sealedTotal += n
            onProgress(plainTotal)
            if (plainTotal > MAX_FILE_BYTES) throw FileTooLargeException()
            if (isFinal) break
            val t = current; current = next; next = t
            curLen = nextLen
            index++
        }
        return Sealed(plainTotal, sealedTotal, hex(digest.digest()))
    }

    /**
     * Open [sealed] into [output]. Refuses the whole file — deleting [output] —
     * unless its length is exactly `sealedLength(sizeBytes, chunkSize)` and
     * every chunk opens with its own index and final flag; with
     * [expectedSha256], the plaintext must hash to it as well. This catches bit
     * flips, reordered chunks, a truncation at a chunk boundary and appended
     * chunks (the four `mustFail` vectors).
     */
    fun decryptFile(
        key: ByteArray,
        sealed: File,
        output: File,
        sizeBytes: Long,
        chunkSize: Int,
        expectedSha256: String? = null,
        checkActive: () -> Unit = {},
        onProgress: (Long) -> Unit = {},
    ) {
        try {
            FileInputStream(sealed).use { ins ->
                FileOutputStream(output).use { outs ->
                    decrypt(key, ins, sealed.length(), outs, sizeBytes, chunkSize, expectedSha256, checkActive, onProgress)
                    outs.fd.sync()
                }
            }
        } catch (t: Throwable) {
            output.delete()
            throw t
        }
    }

    /** Stream form of [decryptFile]; [sealedLengthBytes] is the object's real size. */
    fun decrypt(
        key: ByteArray,
        input: InputStream,
        sealedLengthBytes: Long,
        output: OutputStream,
        sizeBytes: Long,
        chunkSize: Int,
        expectedSha256: String? = null,
        checkActive: () -> Unit = {},
        onProgress: (Long) -> Unit = {},
    ) {
        if (key.size != KEY_BYTES) throw MediaIntegrityException("bad key length")
        if (!isValidChunkSize(chunkSize)) throw MediaIntegrityException("chunk size out of range")
        if (sizeBytes < 0 || sizeBytes > MAX_FILE_BYTES) throw MediaIntegrityException("size out of range")
        if (sealedLengthBytes != sealedLength(sizeBytes, chunkSize)) {
            throw MediaIntegrityException("sealed length $sealedLengthBytes does not match the declared size")
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val keySpec = SecretKeySpec(key, "AES")
        val digest = MessageDigest.getInstance("SHA-256")
        val stride = chunkSize + TAG_BYTES
        val buf = ByteArray(stride)
        val plain = ByteArray(chunkSize + TAG_BYTES)
        val n = chunkCount(sizeBytes, chunkSize)
        var remaining = sealedLengthBytes
        var done = 0L
        for (i in 0 until n) {
            checkActive()
            val len = minOf(stride.toLong(), remaining).toInt()
            if (len < TAG_BYTES) throw MediaIntegrityException("truncated chunk")
            try {
                readExactly(input, buf, len)
            } catch (e: EOFException) {
                throw MediaIntegrityException("the object ended early", e)
            }
            val opened = try {
                cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(TAG_BYTES * 8, nonceFor(i, i == n - 1)))
                cipher.updateAAD(AAD)
                cipher.doFinal(buf, 0, len, plain, 0)
            } catch (e: GeneralSecurityException) {
                throw MediaIntegrityException("chunk $i does not open", e)
            }
            output.write(plain, 0, opened)
            digest.update(plain, 0, opened)
            remaining -= len
            done += opened
            onProgress(done)
        }
        if (input.read() != -1) throw MediaIntegrityException("data after the final chunk")
        if (done != sizeBytes) throw MediaIntegrityException("plaintext length mismatch")
        if (expectedSha256 != null && !hex(digest.digest()).equals(expectedSha256, ignoreCase = true)) {
            throw MediaIntegrityException("plaintext hash mismatch")
        }
    }

    /** In-memory convenience for small data and tests. */
    fun encryptBytes(key: ByteArray, plaintext: ByteArray, chunkSize: Int = DEFAULT_CHUNK): ByteArray {
        val out = java.io.ByteArrayOutputStream(sealedLength(plaintext.size.toLong(), chunkSize).toInt())
        encrypt(key, plaintext.inputStream(), out, chunkSize)
        return out.toByteArray()
    }

    /** In-memory convenience for small data and tests; throws [MediaIntegrityException]. */
    fun decryptBytes(key: ByteArray, sealed: ByteArray, sizeBytes: Long, chunkSize: Int, expectedSha256: String? = null): ByteArray {
        val out = java.io.ByteArrayOutputStream(maxOf(0L, sizeBytes).coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
        decrypt(key, sealed.inputStream(), sealed.size.toLong(), out, sizeBytes, chunkSize, expectedSha256)
        return out.toByteArray()
    }

    fun sha256Hex(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { ins ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val r = ins.read(buf)
                if (r < 0) break
                digest.update(buf, 0, r)
            }
        }
        return hex(digest.digest())
    }

    internal fun hex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(HEX[v ushr 4]).append(HEX[v and 0x0F])
        }
        return sb.toString()
    }

    private val HEX = "0123456789abcdef".toCharArray()

    /** Reads until [buf] is full or the stream ends; returns how many bytes it got. */
    private fun readFully(input: InputStream, buf: ByteArray): Int {
        var off = 0
        while (off < buf.size) {
            val r = input.read(buf, off, buf.size - off)
            if (r < 0) break
            off += r
        }
        return off
    }

    private fun readExactly(input: InputStream, buf: ByteArray, len: Int) {
        var off = 0
        while (off < len) {
            val r = input.read(buf, off, len - off)
            if (r < 0) throw EOFException()
            off += r
        }
    }
}
// END COPY kotlin-mediav2
