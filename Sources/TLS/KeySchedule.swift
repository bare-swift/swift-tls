// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// The TLS 1.3 key schedule without PSKs (RFC 8446 § 7.1). The crate's
/// `tls13::key_schedule`, client side.
struct KeySchedule {
    let hash: HashAlgorithm
    /// The current secret: early, then handshake, then master.
    private(set) var current: [UInt8]

    /// Starts from an all-zero PSK, giving the early secret.
    init(hash: HashAlgorithm) {
        self.hash = hash
        current = hash.extract(salt: [], ikm: [UInt8](repeating: 0, count: hash.outputLength))
    }

    /// `Derive-Secret(Secret, Label, Messages)` with a transcript hash given.
    func deriveSecret(_ secret: [UInt8], _ label: String, _ transcriptHash: [UInt8]) -> [UInt8] {
        hash.expandLabel(secret: secret, label: label, context: transcriptHash, length: hash.outputLength)
    }

    private var emptyHash: [UInt8] { hash.hash([]) }

    /// Moves to the next stage: `HKDF-Extract(Derive-Secret(current, "derived", ""), ikm)`.
    mutating func input(_ ikm: [UInt8]) {
        let salt = deriveSecret(current, "derived", emptyHash)
        current = hash.extract(salt: salt, ikm: ikm)
    }

    /// Mixes in the (EC)DHE shared secret: early secret to handshake secret.
    mutating func inputSecret(_ sharedSecret: [UInt8]) { input(sharedSecret) }

    /// Mixes in zeros: handshake secret to master secret.
    mutating func inputEmpty() { input([UInt8](repeating: 0, count: hash.outputLength)) }

    func clientHandshakeTrafficSecret(_ h: [UInt8]) -> [UInt8] { deriveSecret(current, "c hs traffic", h) }
    func serverHandshakeTrafficSecret(_ h: [UInt8]) -> [UInt8] { deriveSecret(current, "s hs traffic", h) }
    func clientApplicationTrafficSecret(_ h: [UInt8]) -> [UInt8] { deriveSecret(current, "c ap traffic", h) }
    func serverApplicationTrafficSecret(_ h: [UInt8]) -> [UInt8] { deriveSecret(current, "s ap traffic", h) }
    func exporterMasterSecret(_ h: [UInt8]) -> [UInt8] { deriveSecret(current, "exp master", h) }
    func resumptionMasterSecret(_ h: [UInt8]) -> [UInt8] { deriveSecret(current, "res master", h) }

    /// `finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)`,
    /// then `HMAC(finished_key, transcript hash)` (RFC 8446 § 4.4.4).
    func signFinished(baseKey: [UInt8], transcriptHash: [UInt8]) -> [UInt8] {
        let key = hash.expandLabel(secret: baseKey, label: "finished", context: [], length: hash.outputLength)
        return hash.hmac(key: key, transcriptHash)
    }

    /// The next application traffic secret after a KeyUpdate (RFC 8446 § 7.2).
    func nextTrafficSecret(_ secret: [UInt8]) -> [UInt8] {
        hash.expandLabel(secret: secret, label: "traffic upd", context: [], length: hash.outputLength)
    }

    /// RFC 8446 § 7.5 exporter.
    func exportKeyingMaterial(exporterSecret: [UInt8], label: [UInt8], context: [UInt8]?, length: Int) -> [UInt8] {
        var w = Writer()
        w.u16(UInt16(length))
        w.payload(.u8, Array("tls13 ".utf8) + label)
        w.payload(.u8, emptyHash)
        let secret = hash.expand(prk: exporterSecret, info: w.bytes, length: hash.outputLength)
        let ctxHash = hash.hash(context ?? [])
        var w2 = Writer()
        w2.u16(UInt16(length))
        w2.payload(.u8, Array("tls13 exporter".utf8))
        w2.payload(.u8, ctxHash)
        return hash.expand(prk: secret, info: w2.bytes, length: length)
    }
}

/// The key and IV for one direction, derived from a traffic secret
/// (RFC 8446 § 7.3).
struct TrafficKeys {
    var key: [UInt8]
    var iv: [UInt8]

    init(secret: [UInt8], suite: SupportedCipherSuite) {
        key = suite.hash.expandLabel(secret: secret, label: "key", context: [], length: suite.aead.keyLength)
        iv = suite.hash.expandLabel(secret: secret, label: "iv", context: [], length: AEADAlgorithm.nonceLength)
    }
}

/// The handshake transcript. Messages are kept until the hash is known, as
/// the crate's `HandshakeHashBuffer` does; afterwards the bytes are kept and
/// hashed on demand, which is cheap for a handshake bounded at 64 KiB a
/// message.
struct Transcript {
    private(set) var bytes: [UInt8] = []

    mutating func add(_ message: some Sequence<UInt8>) { bytes.append(contentsOf: message) }

    func currentHash(_ hash: HashAlgorithm) -> [UInt8] { hash.hash(bytes) }

    /// Replaces ClientHello1 with `message_hash` (RFC 8446 § 4.4.1), for a
    /// HelloRetryRequest. The crate's `into_hrr_buffer`.
    mutating func rollupForHelloRetryRequest(_ hash: HashAlgorithm) {
        let h = hash.hash(bytes)
        bytes = handshakeMessage(.messageHash, h)
    }
}

/// The CertificateVerify signed content (RFC 8446 § 4.4.3).
func constructServerVerifyMessage(_ transcriptHash: [UInt8]) -> [UInt8] {
    [UInt8](repeating: 0x20, count: 64) + Array("TLS 1.3, server CertificateVerify".utf8) + [0] + transcriptHash
}
