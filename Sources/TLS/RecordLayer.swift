// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// Record framing constants (RFC 8446 § 5).
enum RecordLimits {
    static let headerSize = 5
    /// The largest record payload accepted on the wire: rustls's
    /// `MAX_PAYLOAD`, 2^14 + 2048, which leaves room for TLS 1.2 peers'
    /// padding. TLS 1.3 plaintext is checked against `maxFragmentLength`
    /// after decryption.
    static let maxPayload = 16_384 + 2048
    /// The largest plaintext fragment (2^14).
    static let maxFragmentLength = 16_384
    /// The largest handshake message accepted.
    static let maxHandshakeSize = 0xffff
    /// Consecutive empty records allowed before giving up.
    static let allowedConsecutiveEmptyFragments = 32
    /// Read sequence number at which a close_notify is sent.
    static let seqSoftLimit: UInt64 = 0xffff_ffff_ffff_0000
    /// Write sequence number at which encryption is refused.
    static let seqHardLimit: UInt64 = 0xffff_ffff_ffff_fffe
}

/// A record as read from the wire, before decryption.
struct OpaqueRecord {
    var type: ContentType
    var version: ProtocolVersion
    var payload: ArraySlice<UInt8>
}

/// Reads one record header and checks it as rustls's
/// `read_opaque_message_header` does. Returns nil if more bytes are needed.
func readRecord(_ buffer: ArraySlice<UInt8>) throws(InvalidMessage) -> (OpaqueRecord, Int)? {
    guard buffer.count >= RecordLimits.headerSize else { return nil }
    let i = buffer.startIndex
    let type = ContentType(rawValue: buffer[i])
    switch type {
    case .changeCipherSpec, .alert, .handshake, .applicationData, .heartbeat: break
    default: throw .invalidContentType
    }
    let version = ProtocolVersion(rawValue: UInt16(buffer[i + 1]) << 8 | UInt16(buffer[i + 2]))
    let named: Set<UInt16> = [0x0002, 0xfeff, 0xfefd, 0xfefc]
    if version.rawValue & 0xff00 != 0x0300 && !named.contains(version.rawValue) {
        throw .unknownProtocolVersion
    }
    let length = Int(buffer[i + 3]) << 8 | Int(buffer[i + 4])
    if type != .applicationData && length == 0 { throw .invalidEmptyPayload }
    if length >= RecordLimits.maxPayload { throw .messageTooLarge }
    guard buffer.count >= RecordLimits.headerSize + length else { return nil }
    let payload = buffer[(i + RecordLimits.headerSize)..<(i + RecordLimits.headerSize + length)]
    return (OpaqueRecord(type: type, version: version, payload: payload), RecordLimits.headerSize + length)
}

enum PreEncryptAction: Equatable {
    case nothing
    /// Update the key (TLS 1.3) before writing more.
    case refreshOrClose
    /// Write nothing more with this key.
    case refuse
}

/// One direction's AEAD state.
struct RecordProtection {
    let suite: SupportedCipherSuite
    let keys: TrafficKeys
    var sequence: UInt64 = 0
    /// Once a write would reach this, the key must be updated first. The
    /// crate's `write_seq_max`.
    let writeLimit: UInt64

    init(suite: SupportedCipherSuite, secret: [UInt8]) {
        self.suite = suite
        self.keys = TrafficKeys(secret: secret, suite: suite)
        self.writeLimit = min(RecordLimits.seqSoftLimit, suite.confidentialityLimit)
    }

    /// The crate's `pre_encrypt_action`: whether `add` more records may be
    /// written with this key.
    func preEncryptAction(_ add: UInt64) -> PreEncryptAction {
        let (v, overflow) = sequence.addingReportingOverflow(add)
        if overflow || v >= RecordLimits.seqHardLimit { return .refuse }
        if v >= writeLimit { return .refreshOrClose }
        return .nothing
    }

    /// The per-record nonce: the IV XORed with the padded sequence number.
    func nonce() -> [UInt8] {
        var n = keys.iv
        for i in 0..<8 {
            n[n.count - 1 - i] ^= UInt8(truncatingIfNeeded: sequence >> (8 * UInt64(i)))
        }
        return n
    }

    static func aad(_ length: Int) -> [UInt8] {
        [ContentType.applicationData.rawValue, 0x03, 0x03, UInt8(truncatingIfNeeded: length >> 8), UInt8(truncatingIfNeeded: length)]
    }

    /// Encrypts one fragment as a TLSCiphertext record, header included.
    mutating func seal(type: ContentType, _ fragment: ArraySlice<UInt8>) throws(TLSError) -> [UInt8] {
        guard sequence < RecordLimits.seqHardLimit else { throw .encryptError }
        let length = fragment.count + 1 + AEADAlgorithm.tagLength
        var inner = Array(fragment)
        inner.append(type.rawValue)
        let header = Self.aad(length)
        let sealed = try suite.aead.seal(key: keys.key, nonce: nonce(), aad: header, plaintext: inner)
        sequence += 1
        return header + sealed
    }

    /// Decrypts a record's payload and strips its padding. The crate's
    /// `Tls13MessageDecrypter::decrypt` and `into_tls13_unpadded_message`.
    mutating func open(_ payload: ArraySlice<UInt8>) throws(TLSError) -> (ContentType, [UInt8]) {
        var plain = try suite.aead.open(
            key: keys.key, nonce: nonce(), aad: Self.aad(payload.count), ciphertext: payload)
        sequence += 1
        if plain.count > RecordLimits.maxFragmentLength + 1 { throw .peerSentOversizedRecord }
        while let last = plain.last, last == 0 { plain.removeLast() }
        guard let type = plain.popLast() else { throw .peerMisbehaved(.illegalTLSInnerPlaintext) }
        if ContentType(rawValue: type) == .changeCipherSpec { throw .peerMisbehaved(.illegalMiddleboxChangeCipherSpec) }
        if plain.count > RecordLimits.maxFragmentLength { throw .peerSentOversizedRecord }
        return (ContentType(rawValue: type), plain)
    }
}

/// Joins handshake records into handshake messages. The crate's
/// `HandshakeDeframer`.
struct HandshakeJoiner {
    private var buffer: [UInt8] = []

    /// True when no partial message is buffered.
    var isAligned: Bool { buffer.isEmpty }

    mutating func add(_ bytes: some Sequence<UInt8>) { buffer.append(contentsOf: bytes) }

    /// Removes and returns the next complete message, header included.
    mutating func next() throws(InvalidMessage) -> [UInt8]? {
        guard buffer.count >= 4 else { return nil }
        let length = Int(buffer[1]) << 16 | Int(buffer[2]) << 8 | Int(buffer[3])
        if length > RecordLimits.maxHandshakeSize { throw .handshakePayloadTooLarge }
        guard buffer.count >= 4 + length else { return nil }
        let message = Array(buffer[0..<(4 + length)])
        buffer.removeFirst(4 + length)
        return message
    }
}
