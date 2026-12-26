// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Crypto  // swift-crypto links Foundation transitively; this target doesn't import it

/// A hash function used by a cipher suite's key schedule and transcript.
enum HashAlgorithm: Sendable, Hashable {
    case sha256
    case sha384

    var outputLength: Int { self == .sha256 ? 32 : 48 }

    func hash(_ data: [UInt8]) -> [UInt8] {
        switch self {
        case .sha256: return Array(SHA256.hash(data: data))
        case .sha384: return Array(SHA384.hash(data: data))
        }
    }

    func hmac(key: [UInt8], _ data: [UInt8]) -> [UInt8] {
        let k = SymmetricKey(data: key)
        switch self {
        case .sha256: return Array(HMAC<SHA256>.authenticationCode(for: data, using: k))
        case .sha384: return Array(HMAC<SHA384>.authenticationCode(for: data, using: k))
        }
    }

    /// HKDF-Extract (RFC 5869 § 2.2).
    func extract(salt: [UInt8], ikm: [UInt8]) -> [UInt8] {
        hmac(key: salt, ikm)
    }

    /// HKDF-Expand (RFC 5869 § 2.3).
    func expand(prk: [UInt8], info: [UInt8], length: Int) -> [UInt8] {
        var out: [UInt8] = []
        var t: [UInt8] = []
        var counter: UInt8 = 1
        while out.count < length {
            t = hmac(key: prk, t + info + [counter])
            out += t
            counter &+= 1
        }
        return Array(out.prefix(length))
    }

    /// HKDF-Expand-Label (RFC 8446 § 7.1).
    func expandLabel(secret: [UInt8], label: String, context: [UInt8], length: Int) -> [UInt8] {
        var w = Writer()
        w.u16(UInt16(length))
        w.payload(.u8, Array("tls13 ".utf8) + Array(label.utf8))
        w.payload(.u8, context)
        return expand(prk: secret, info: w.bytes, length: length)
    }
}

/// An AEAD algorithm used by a TLS 1.3 cipher suite.
enum AEADAlgorithm: Sendable, Hashable {
    case aes128GCM
    case aes256GCM
    case chacha20Poly1305

    var keyLength: Int { self == .aes128GCM ? 16 : 32 }
    static let nonceLength = 12
    static let tagLength = 16

    func seal(key: [UInt8], nonce: [UInt8], aad: [UInt8], plaintext: [UInt8]) throws(TLSError) -> [UInt8] {
        let k = SymmetricKey(data: key)
        do {
            switch self {
            case .aes128GCM, .aes256GCM:
                let box = try AES.GCM.seal(plaintext, using: k, nonce: AES.GCM.Nonce(data: nonce), authenticating: aad)
                return Array(box.ciphertext) + Array(box.tag)
            case .chacha20Poly1305:
                let box = try ChaChaPoly.seal(
                    plaintext, using: k, nonce: ChaChaPoly.Nonce(data: nonce), authenticating: aad)
                return Array(box.ciphertext) + Array(box.tag)
            }
        } catch {
            throw .encryptError
        }
    }

    func open(key: [UInt8], nonce: [UInt8], aad: [UInt8], ciphertext: ArraySlice<UInt8>) throws(TLSError) -> [UInt8] {
        guard ciphertext.count >= Self.tagLength else { throw .decryptError }
        let body = ciphertext.dropLast(Self.tagLength)
        let tag = ciphertext.suffix(Self.tagLength)
        let k = SymmetricKey(data: key)
        do {
            switch self {
            case .aes128GCM, .aes256GCM:
                let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: body, tag: tag)
                return Array(try AES.GCM.open(box, using: k, authenticating: aad))
            case .chacha20Poly1305:
                let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce), ciphertext: body, tag: tag)
                return Array(try ChaChaPoly.open(box, using: k, authenticating: aad))
            }
        } catch {
            throw .decryptError
        }
    }
}

/// A TLS 1.3 cipher suite this client implements. The crate's
/// `Tls13CipherSuite`.
public struct SupportedCipherSuite: Sendable, Hashable, CustomStringConvertible {
    /// The suite's IANA identifier.
    public let suite: CipherSuite
    let hash: HashAlgorithm
    let aead: AEADAlgorithm
    /// Records one key may encrypt before the client updates it: the
    /// crate's `confidentiality_limit` (draft-irtf-cfrg-aead-limits).
    let confidentialityLimit: UInt64

    /// TLS_AES_128_GCM_SHA256.
    public static let TLS13_AES_128_GCM_SHA256 = SupportedCipherSuite(
        suite: .TLS13_AES_128_GCM_SHA256, hash: .sha256, aead: .aes128GCM, confidentialityLimit: 1 << 24)
    /// TLS_AES_256_GCM_SHA384.
    public static let TLS13_AES_256_GCM_SHA384 = SupportedCipherSuite(
        suite: .TLS13_AES_256_GCM_SHA384, hash: .sha384, aead: .aes256GCM, confidentialityLimit: 1 << 24)
    /// TLS_CHACHA20_POLY1305_SHA256.
    public static let TLS13_CHACHA20_POLY1305_SHA256 = SupportedCipherSuite(
        suite: .TLS13_CHACHA20_POLY1305_SHA256, hash: .sha256, aead: .chacha20Poly1305, confidentialityLimit: .max)

    /// All implemented suites, in rustls's default preference order.
    public static let all: [SupportedCipherSuite] = [
        TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256,
    ]

    public var description: String { suite.description }
}
