// SPDX-License-Identifier: Apache-2.0
//
// Copied from the iOS apps (`MediaV2Crypto.swift`, main). No edits.

import Foundation
import CryptoKit

// BEGIN COPY swift-mediav2
// MARK: - media_v2 file format

/// The media_v2 file format — spec/CORE-SPEC.md §6 §1, byte for
/// byte with the Node reference (`tools/media-v2/reference.mjs`) and Android
/// (`MediaV2Crypto.kt`). Tests: `MediaV2CryptoVectorTests` runs every shared
/// vector both ways and fails all `mustFail`.
///
/// - a fresh random 256-bit key PER FILE (it travels only inside the encrypted
///   `media_chat` message, so the server never sees it);
/// - the plaintext in chunks of `chunkSize` bytes (senders: 1 MiB), an empty
///   file being one empty chunk;
/// - each chunk sealed with AES-256-GCM, 16-byte tag, AAD `pinky-media-v2`,
///   nonce = 8-byte big-endian chunk index ‖ 00 00 00 ‖ final flag;
/// - the object is the sealed chunks back to back, no header, so chunk *i*
///   sits at `i · (chunkSize + 16)` and a range read can start anywhere.
///
/// Everything here is FILE → FILE, one chunk at a time: a 2 GB video never
/// lands in memory. Callers run it off the main actor (`Task.detached`).
public enum MediaV2Crypto {

    /// The AAD every chunk is sealed with.
    public static let aadASCII = "pinky-media-v2"
    static let aad = Data(aadASCII.utf8)

    public static let tagBytes = 16
    public static let keyBytes = 32

    /// What senders use.
    public static let defaultChunk = 1024 * 1024
    /// What receivers accept from a message (MEDIA-V2.md §1).
    public static let minChunk = 64
    public static let maxChunk = 16 * 1024 * 1024

    /// Largest plaintext a couple can send — the server's media policy
    /// `MAX_FILE_BYTES` (2 GiB).
    public static let maxFileBytes: Int64 = 2 * 1024 * 1024 * 1024

    // MARK: - Errors

    /// Any reason a sealed object is refused, or a seal could not be made.
    public enum CryptoFailure: Error, Equatable, Sendable {
        /// Wrong length, a chunk that does not open, a hash mismatch — the
        /// whole file is rejected.
        case integrity(String)
        /// The plaintext grew past ``maxFileBytes`` while it was being sealed.
        case fileTooLarge
        /// The file could not be read or written.
        case io(String)
        /// `checkActive` asked for a stop.
        case cancelled
    }

    // MARK: - Small helpers

    public static func newFileKey() -> Data {
        var bytes = [UInt8](repeating: 0, count: keyBytes)
        _ = SecRandomCopyBytes(kSecRandomDefault, keyBytes, &bytes)
        return Data(bytes)
    }

    public static func isValidChunkSize(_ chunkSize: Int) -> Bool {
        chunkSize >= minChunk && chunkSize <= maxChunk
    }

    /// 12-byte nonce: 8-byte big-endian chunk index, three zero bytes, the final flag.
    public static func nonce(index: Int64, isFinal: Bool) -> Data {
        precondition(index >= 0)
        var out = Data(count: 12)
        let value = UInt64(index)
        for i in 0..<8 {
            out[i] = UInt8(truncatingIfNeeded: value >> (56 - 8 * UInt64(i)))
        }
        out[11] = isFinal ? 1 : 0
        return out
    }

    /// `n = max(1, ceil(len / chunkSize))`.
    public static func chunkCount(plainLength: Int64, chunkSize: Int) -> Int64 {
        precondition(plainLength >= 0 && chunkSize > 0)
        if plainLength == 0 { return 1 }
        return (plainLength + Int64(chunkSize) - 1) / Int64(chunkSize)
    }

    /// The object's size for a plaintext of `plainLength` bytes: `len + 16·n`.
    public static func sealedLength(_ plainLength: Int64, chunkSize: Int = defaultChunk) -> Int64 {
        plainLength + Int64(tagBytes) * chunkCount(plainLength: plainLength, chunkSize: chunkSize)
    }

    /// The plaintext length an object of `sealedLength` bytes must hold, or nil
    /// when no plaintext seals to that size (a final chunk shorter than its tag).
    public static func plainLength(sealedLength: Int64, chunkSize: Int) -> Int64? {
        guard sealedLength >= Int64(tagBytes), chunkSize > 0 else { return nil }
        let stride = Int64(chunkSize) + Int64(tagBytes)
        let full = sealedLength / stride
        let rest = sealedLength % stride
        let plain: Int64
        if rest == 0 {
            plain = full * Int64(chunkSize)
        } else if rest < Int64(tagBytes) {
            return nil
        } else {
            plain = full * Int64(chunkSize) + (rest - Int64(tagBytes))
        }
        return Self.sealedLength(plain, chunkSize: chunkSize) == sealedLength ? plain : nil
    }

    /// What sealing a file produced.
    public struct SealResult: Equatable, Sendable {
        public let sizeBytes: Int64
        public let sealedBytes: Int64
        public let sha256Hex: String

        public init(sizeBytes: Int64, sealedBytes: Int64, sha256Hex: String) {
            self.sizeBytes = sizeBytes
            self.sealedBytes = sealedBytes
            self.sha256Hex = sha256Hex
        }
    }

    // MARK: - Encrypt

    /// Seal `input` into `output` (overwritten). The final chunk is decided by
    /// what the file actually holds, not by a length read beforehand — a file
    /// that changed while it was being read still seals to a well-formed
    /// object. `checkActive` runs between chunks (throw to cancel);
    /// `onProgress` gets the plaintext bytes sealed so far.
    @discardableResult
    public static func encryptFile(
        key: Data,
        input: URL,
        output: URL,
        chunkSize: Int = defaultChunk,
        checkActive: () throws -> Void = {},
        onProgress: (Int64) -> Void = { _ in }
    ) throws -> SealResult {
        guard key.count == keyBytes else { throw CryptoFailure.integrity("media_v2 key must be 32 bytes") }
        guard isValidChunkSize(chunkSize) else { throw CryptoFailure.integrity("chunk size out of range") }

        guard let reader = try? FileHandle(forReadingFrom: input) else {
            throw CryptoFailure.io("cannot open \(input.lastPathComponent)")
        }
        defer { try? reader.close() }

        // A background transfer reads and writes these while the phone is
        // locked, so the protection class is stated here rather than left to
        // whatever the directory happens to carry (review P2-7).
        FileManager.default.createFile(atPath: output.path, contents: nil, attributes: fileProtection)
        guard let writer = try? FileHandle(forWritingTo: output) else {
            throw CryptoFailure.io("cannot write \(output.lastPathComponent)")
        }
        defer { try? writer.close() }
        do { try writer.truncate(atOffset: 0) } catch { throw CryptoFailure.io("cannot truncate") }

        let symmetricKey = SymmetricKey(data: key)
        var digest = SHA256()
        var index: Int64 = 0
        var plainTotal: Int64 = 0
        var sealedTotal: Int64 = 0

        // Look ahead one chunk: the only reliable way to know this one is last.
        var current = try readFully(reader, chunkSize)
        while true {
            try checkActive()
            let next: Data = current.count == chunkSize ? try readFully(reader, chunkSize) : Data()
            let isFinal = next.isEmpty
            let sealed = try seal(current, key: symmetricKey, index: index, isFinal: isFinal)
            do { try writer.write(contentsOf: sealed) } catch { throw CryptoFailure.io("write failed") }
            digest.update(data: current)
            plainTotal += Int64(current.count)
            sealedTotal += Int64(sealed.count)
            onProgress(plainTotal)
            if plainTotal > maxFileBytes { throw CryptoFailure.fileTooLarge }
            if isFinal { break }
            current = next
            index += 1
        }
        do { try writer.synchronize() } catch { throw CryptoFailure.io("sync failed") }
        return SealResult(sizeBytes: plainTotal, sealedBytes: sealedTotal, sha256Hex: hex(Data(digest.finalize())))
    }

    /// In-memory convenience for small data and tests.
    public static func encrypt(_ plaintext: Data, key: Data, chunkSize: Int = defaultChunk) throws -> Data {
        guard key.count == keyBytes else { throw CryptoFailure.integrity("media_v2 key must be 32 bytes") }
        guard isValidChunkSize(chunkSize) else { throw CryptoFailure.integrity("chunk size out of range") }
        let symmetricKey = SymmetricKey(data: key)
        let n = chunkCount(plainLength: Int64(plaintext.count), chunkSize: chunkSize)
        var out = Data()
        out.reserveCapacity(Int(sealedLength(Int64(plaintext.count), chunkSize: chunkSize)))
        for i in 0..<n {
            let start = Int(i) * chunkSize
            let end = min(start + chunkSize, plaintext.count)
            let chunk = start < end ? plaintext.subdata(in: start..<end) : Data()
            out.append(try seal(chunk, key: symmetricKey, index: i, isFinal: i == n - 1))
        }
        return out
    }

    private static func seal(_ chunk: Data, key: SymmetricKey, index: Int64, isFinal: Bool) throws -> Data {
        do {
            let box = try AES.GCM.seal(
                chunk,
                using: key,
                nonce: try AES.GCM.Nonce(data: nonce(index: index, isFinal: isFinal)),
                authenticating: aad
            )
            return box.ciphertext + box.tag
        } catch {
            throw CryptoFailure.integrity("chunk \(index) could not be sealed")
        }
    }

    // MARK: - Decrypt

    /// Open `sealed` into `output`. Refuses the whole file — deleting `output`
    /// — unless its length is exactly `sealedLength(sizeBytes, chunkSize)` and
    /// every chunk opens with its own index and final flag; with
    /// `expectedSHA256`, the plaintext must hash to it as well. This catches
    /// bit flips, reordered chunks, a truncation at a chunk boundary and
    /// appended chunks (the four `mustFail` vectors).
    ///
    /// `sizeBytes` and `chunkSize` come from the ENCRYPTED MESSAGE, never from
    /// the server: the server may not choose what shape the object has.
    public static func decryptFile(
        key: Data,
        sealed: URL,
        output: URL,
        sizeBytes: Int64,
        chunkSize: Int,
        expectedSHA256: String? = nil,
        checkActive: () throws -> Void = {},
        onProgress: (Int64) -> Void = { _ in }
    ) throws {
        do {
            let sealedSize = Int64(fileSize(at: sealed) ?? -1)
            guard let reader = try? FileHandle(forReadingFrom: sealed) else {
                throw CryptoFailure.io("cannot open the downloaded object")
            }
            defer { try? reader.close() }

            // As in `encryptFile`: readable and writable by a background
            // transfer on a locked phone, and no weaker than that.
            FileManager.default.createFile(atPath: output.path, contents: nil, attributes: fileProtection)
            guard let writer = try? FileHandle(forWritingTo: output) else {
                throw CryptoFailure.io("cannot write the decrypted file")
            }
            defer { try? writer.close() }
            try writer.truncate(atOffset: 0)

            try decrypt(
                reader: reader,
                sealedLengthBytes: sealedSize,
                key: key,
                sizeBytes: sizeBytes,
                chunkSize: chunkSize,
                expectedSHA256: expectedSHA256,
                checkActive: checkActive,
                onProgress: onProgress,
                write: { try writer.write(contentsOf: $0) }
            )
            try writer.synchronize()
        } catch {
            try? FileManager.default.removeItem(at: output)
            throw error
        }
    }

    /// In-memory convenience for small data and tests; throws ``CryptoFailure``.
    public static func decrypt(
        _ sealed: Data,
        key: Data,
        sizeBytes: Int64,
        chunkSize: Int,
        expectedSHA256: String? = nil
    ) throws -> Data {
        var out = Data()
        out.reserveCapacity(max(0, Int(min(sizeBytes, Int64(Int.max)))))
        var offset = 0
        try decrypt(
            reader: nil,
            sealedLengthBytes: Int64(sealed.count),
            key: key,
            sizeBytes: sizeBytes,
            chunkSize: chunkSize,
            expectedSHA256: expectedSHA256,
            checkActive: {},
            onProgress: { _ in },
            write: { out.append($0) },
            readExactly: { count in
                let end = min(offset + count, sealed.count)
                guard end > offset || count == 0 else { return Data() }
                let slice = sealed.subdata(in: offset..<end)
                offset = end
                return slice
            }
        )
        return out
    }

    /// The one decrypt loop, over a `FileHandle` or over a closure that hands
    /// out the next bytes. Everything the format promises is checked here.
    private static func decrypt(
        reader: FileHandle?,
        sealedLengthBytes: Int64,
        key: Data,
        sizeBytes: Int64,
        chunkSize: Int,
        expectedSHA256: String?,
        checkActive: () throws -> Void,
        onProgress: (Int64) -> Void,
        write: (Data) throws -> Void,
        readExactly: ((Int) throws -> Data)? = nil
    ) throws {
        guard key.count == keyBytes else { throw CryptoFailure.integrity("bad key length") }
        guard isValidChunkSize(chunkSize) else { throw CryptoFailure.integrity("chunk size out of range") }
        guard sizeBytes >= 0, sizeBytes <= maxFileBytes else { throw CryptoFailure.integrity("size out of range") }
        guard sealedLengthBytes == sealedLength(sizeBytes, chunkSize: chunkSize) else {
            throw CryptoFailure.integrity("sealed length \(sealedLengthBytes) does not match the declared size")
        }

        let symmetricKey = SymmetricKey(data: key)
        var digest = SHA256()
        let stride = Int64(chunkSize) + Int64(tagBytes)
        let n = chunkCount(plainLength: sizeBytes, chunkSize: chunkSize)
        var remaining = sealedLengthBytes
        var done: Int64 = 0

        let next: (Int) throws -> Data = { count in
            if let readExactly { return try readExactly(count) }
            guard let reader else { throw CryptoFailure.io("no source") }
            return try readFully(reader, count)
        }

        for i in 0..<n {
            try checkActive()
            let len = Int(min(stride, remaining))
            guard len >= tagBytes else { throw CryptoFailure.integrity("truncated chunk") }
            let raw = try next(len)
            guard raw.count == len else { throw CryptoFailure.integrity("the object ended early") }
            let cipherEnd = raw.count - tagBytes
            let opened: Data
            do {
                let box = try AES.GCM.SealedBox(
                    nonce: try AES.GCM.Nonce(data: nonce(index: i, isFinal: i == n - 1)),
                    ciphertext: raw.prefix(cipherEnd),
                    tag: raw.suffix(tagBytes)
                )
                opened = try AES.GCM.open(box, using: symmetricKey, authenticating: aad)
            } catch {
                throw CryptoFailure.integrity("chunk \(i) does not open")
            }
            do { try write(opened) } catch { throw CryptoFailure.io("write failed") }
            digest.update(data: opened)
            remaining -= Int64(len)
            done += Int64(opened.count)
            onProgress(done)
        }
        // Nothing may follow the final chunk: the length check above already
        // rules it out, and this catches a source that lied about its length.
        if let reader {
            let trailing = (try? reader.read(upToCount: 1)) ?? nil
            if let trailing, !trailing.isEmpty { throw CryptoFailure.integrity("data after the final chunk") }
        }
        guard done == sizeBytes else { throw CryptoFailure.integrity("plaintext length mismatch") }
        if let expectedSHA256 {
            let actual = hex(Data(digest.finalize()))
            guard actual.caseInsensitiveCompare(expectedSHA256) == .orderedSame else {
                throw CryptoFailure.integrity("plaintext hash mismatch")
            }
        }
    }

    // MARK: - Digests and file helpers

    public static func sha256Hex(fileAt url: URL) throws -> String {
        guard let reader = try? FileHandle(forReadingFrom: url) else {
            throw CryptoFailure.io("cannot open \(url.lastPathComponent)")
        }
        defer { try? reader.close() }
        var digest = SHA256()
        while true {
            let block = try readFully(reader, 256 * 1024)
            if block.isEmpty { break }
            digest.update(data: block)
            if block.count < 256 * 1024 { break }
        }
        return hex(Data(digest.finalize()))
    }

    public static func sha256Hex(_ data: Data) -> String {
        hex(Data(SHA256.hash(data: data)))
    }

    public static func hex(_ data: Data) -> String {
        var out = ""
        out.reserveCapacity(data.count * 2)
        for byte in data {
            out.append(hexDigits[Int(byte >> 4)])
            out.append(hexDigits[Int(byte & 0x0F)])
        }
        return out
    }

    private static let hexDigits = Array("0123456789abcdef")

    /// What every file this writes is protected with: available once the phone
    /// has been unlocked at least since boot, which is what a background
    /// URLSession needs to keep a transfer moving on a locked phone. The same
    /// class `TransferDirectory` and `MediaFileStore` use.
    static var fileProtection: [FileAttributeKey: Any] {
        [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication]
    }

    /// The file's size from its metadata, or nil when it is not a regular file.
    public static func fileSize(at url: URL) -> Int? {
        guard let values = try? url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey]),
              values.isRegularFile != false else { return nil }
        return values.fileSize
    }

    /// Reads until `count` bytes are in hand or the file ends.
    private static func readFully(_ handle: FileHandle, _ count: Int) throws -> Data {
        var out = Data()
        out.reserveCapacity(count)
        while out.count < count {
            let block: Data?
            do { block = try handle.read(upToCount: count - out.count) } catch { throw CryptoFailure.io("read failed") }
            guard let block, !block.isEmpty else { break }
            out.append(block)
        }
        return out
    }
}
// END COPY swift-mediav2
