// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Testing

@testable import TLS

/// Ports of the unit tests in rustls `src/msgs/deframer/mod.rs`,
/// `src/msgs/deframer/handshake.rs` and `src/enums.rs`, with the crate's
/// `src/testdata/` files.
@Suite struct RecordLayerTests {
    func rustlsFixture(_ name: String) -> [UInt8] {
        readFile(fixturesDirectory + "/rustls/" + name)
    }

    func records(_ bytes: [UInt8]) throws(InvalidMessage) -> (types: [ContentType], consumed: Int) {
        var types: [ContentType] = []
        var consumed = 0
        while let (record, used) = try readRecord(bytes[consumed...]) {
            types.append(record.type)
            consumed += used
        }
        return (types, consumed)
    }

    @Test func iteratorEmptyBeforeHeaderReceived() throws {
        for prefix in [[], [0x16], [0x16, 0x03], [0x16, 0x03, 0x03], [0x16, 0x03, 0x03, 0x00], [0x16, 0x03, 0x03, 0x00, 0x01]] as [[UInt8]] {
            #expect(try readRecord(prefix[...]) == nil)
        }
    }

    @Test func iterateOneMessage() throws {
        let (types, consumed) = try records([0x17, 0x03, 0x03, 0x00, 0x01, 0x00])
        #expect(types == [.applicationData])
        #expect(consumed == 6)
    }

    @Test func iterateTwoMessages() throws {
        let (types, consumed) = try records([0x16, 0x03, 0x03, 0x00, 0x01, 0x00, 0x17, 0x03, 0x03, 0x00, 0x01, 0x00])
        #expect(types == [.handshake, .applicationData])
        #expect(consumed == 12)
    }

    @Test func invalidProtocolVersionRejected() {
        #expect(throws: InvalidMessage.unknownProtocolVersion) {
            try readRecord(rustlsFixture("deframer-invalid-version.bin")[...])
        }
    }

    @Test func invalidContentTypeRejected() {
        #expect(throws: InvalidMessage.invalidContentType) {
            try readRecord(rustlsFixture("deframer-invalid-contenttype.bin")[...])
        }
    }

    @Test func excessMessageLengthRejected() {
        #expect(throws: InvalidMessage.messageTooLarge) {
            try readRecord(rustlsFixture("deframer-invalid-length.bin")[...])
        }
    }

    @Test func zeroMessageLengthRejected() {
        #expect(throws: InvalidMessage.invalidEmptyPayload) {
            try readRecord(rustlsFixture("deframer-invalid-empty.bin")[...])
        }
    }

    @Test func iteratorOverManyMessages() throws {
        let hello = rustlsFixture("deframer-test.1.bin")
        let (types, consumed) = try records(hello + hello + hello)
        #expect(types == [.handshake, .handshake, .handshake])
        #expect(consumed == hello.count * 3)
    }

    /// `exercise_fuzz_deframer`: no input crashes the reader.
    @Test func exerciseFuzzDeframer() {
        _ = try? records([0xff, 0xff, 0xff, 0xff, 0xff])
        let full: [UInt8] = [0x16, 0x03, 0x03, 0x00, 0x01, 0xff]
        for prefix in 0..<7 {
            _ = try? records(Array(full.prefix(prefix)))
        }
    }

    // MARK: - Handshake joining

    /// `coalesce` and `append`: a message split across records.
    @Test func joinsSplitMessage() throws {
        var joiner = HandshakeJoiner()
        joiner.add([0x21])
        #expect(try joiner.next() == nil)
        joiner.add([0x00, 0x00])
        #expect(try joiner.next() == nil)
        joiner.add([0x01, 0xff])
        #expect(try joiner.next() == [0x21, 0x00, 0x00, 0x01, 0xff])
        #expect(joiner.isAligned)

        joiner.add([0x21, 0, 0, 5])
        joiner.add([1, 2, 3, 4, 5])
        #expect(try joiner.next() == [0x21, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5])
    }

    /// `coalesce_rejects_excess_size_message`
    @Test func rejectsExcessSizeMessage() {
        var joiner = HandshakeJoiner()
        joiner.add([0x21, 0x01, 0x00])
        joiner.add([0x00, 0xab])
        #expect(throws: InvalidMessage.handshakePayloadTooLarge) { try joiner.next() }
    }

    /// `iter_only_returns_full_messages`
    @Test func onlyReturnsFullMessages() throws {
        var joiner = HandshakeJoiner()
        joiner.add([0x21, 0, 0, 1, 0xab])
        joiner.add([0x21, 0, 0, 1])
        #expect(try joiner.next() == [0x21, 0x00, 0x00, 0x01, 0xab])
        #expect(try joiner.next() == nil)
        #expect(!joiner.isAligned)
    }

    /// `handshake_flight`: a realistic server flight, five messages.
    @Test func handshakeFlight() throws {
        let input = rustlsFixture("handshake-test.1.bin")
        var joiner = HandshakeJoiner()
        var consumed = 0
        while let (record, used) = try readRecord(input[consumed...]) {
            #expect(record.type == .handshake)
            joiner.add(record.payload)
            consumed += used
        }
        #expect(consumed == 4280)
        var count = 0
        while try joiner.next() != nil { count += 1 }
        #expect(count == 5)
        #expect(joiner.isAligned)
    }

    // MARK: - Record protection

    @Test func sealOpenRoundTrip() throws {
        for suite in SupportedCipherSuite.all {
            let secret = [UInt8](repeating: 7, count: suite.hash.outputLength)
            var a = RecordProtection(suite: suite, secret: secret)
            var b = RecordProtection(suite: suite, secret: secret)
            for n in [0, 1, 100, RecordLimits.maxFragmentLength] {
                let record = try a.seal(type: .applicationData, [UInt8](repeating: 0x42, count: n)[...])
                let (type, plain) = try b.open(record[5...])
                #expect(type == .applicationData)
                #expect(plain.count == n)
            }
        }
    }

    /// `tls13_unpadded_message_rejects_protected_change_cipher_spec`, and
    /// the inner plaintext checks around it.
    @Test func innerPlaintextChecks() throws {
        let suite = SupportedCipherSuite.TLS13_AES_128_GCM_SHA256
        let secret = [UInt8](repeating: 1, count: 32)
        func sealRaw(_ inner: [UInt8]) throws -> [UInt8] {
            let p = RecordProtection(suite: suite, secret: secret)
            let header = RecordProtection.aad(inner.count + 16)
            return try suite.aead.seal(key: p.keys.key, nonce: p.nonce(), aad: header, plaintext: inner)
        }
        var opener = RecordProtection(suite: suite, secret: secret)
        #expect(throws: TLSError.peerMisbehaved(.illegalMiddleboxChangeCipherSpec)) {
            try opener.open(try sealRaw([1, ContentType.changeCipherSpec.rawValue])[...])
        }
        opener = RecordProtection(suite: suite, secret: secret)
        #expect(throws: TLSError.peerMisbehaved(.illegalTLSInnerPlaintext)) {
            try opener.open(try sealRaw([0, 0, 0])[...])
        }
        opener = RecordProtection(suite: suite, secret: secret)
        // Padding is allowed and stripped.
        let (type, plain) = try opener.open(try sealRaw([9, ContentType.applicationData.rawValue, 0, 0, 0])[...])
        #expect(type == .applicationData)
        #expect(plain == [9])
        opener = RecordProtection(suite: suite, secret: secret)
        #expect(throws: TLSError.peerSentOversizedRecord) {
            try opener.open(try sealRaw([UInt8](repeating: 1, count: RecordLimits.maxFragmentLength + 1) + [23])[...])
        }
        opener = RecordProtection(suite: suite, secret: secret)
        #expect(throws: TLSError.decryptError) {
            var record = try sealRaw([1, 23])
            record[0] ^= 1
            try opener.open(record[...])
        }
    }

    /// `pre_encrypt_action_checks_limits`, with the crate's numbers. The
    /// write limit comes from the cipher suite, so the small cases use a
    /// suite with a limit of 10.
    @Test func preEncryptActionChecksLimits() {
        func action(limit: UInt64, sequence: UInt64, add: UInt64) -> PreEncryptAction {
            let base = SupportedCipherSuite.TLS13_AES_128_GCM_SHA256
            let suite = SupportedCipherSuite(suite: base.suite, hash: base.hash, aead: base.aead, confidentialityLimit: limit)
            var p = RecordProtection(suite: suite, secret: [UInt8](repeating: 0, count: 32))
            p.sequence = sequence
            return p.preEncryptAction(add)
        }
        #expect(action(limit: 10, sequence: 8, add: 1) == .nothing)
        #expect(action(limit: 10, sequence: 8, add: 2) == .refreshOrClose)
        #expect(action(limit: 10, sequence: 11, add: 0) == .refreshOrClose)
        #expect(action(limit: .max, sequence: RecordLimits.seqHardLimit - 1, add: 0) == .refreshOrClose)
        #expect(action(limit: .max, sequence: RecordLimits.seqHardLimit - 1, add: 1) == .refuse)
    }

    @Test func confidentialityLimits() {
        #expect(SupportedCipherSuite.TLS13_AES_128_GCM_SHA256.confidentialityLimit == 1 << 24)
        #expect(SupportedCipherSuite.TLS13_AES_256_GCM_SHA384.confidentialityLimit == 1 << 24)
        #expect(SupportedCipherSuite.TLS13_CHACHA20_POLY1305_SHA256.confidentialityLimit == .max)
    }

    // MARK: - Enums

    /// `tls13_signature_restrictions`
    @Test func tls13SignatureRestrictions() {
        for denied: UInt16 in [0x0201, 0x0401, 0x0501, 0x0601, 0x0201, 0x0202, 0x0203, 0x0204, 0x0205, 0x0206] {
            #expect(!SignatureScheme(rawValue: denied).supportedInTLS13)
        }
        for allowed: UInt16 in [0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x0804, 0x0805, 0x0806, 0x081a, 0x081b, 0x081c] {
            #expect(SignatureScheme(rawValue: allowed).supportedInTLS13)
        }
    }

    /// `test_enums`: names and values round-trip.
    @Test func enumRoundTrips() {
        #expect(ContentType.changeCipherSpec.rawValue == 20)
        #expect(ContentType.heartbeat.rawValue == 24)
        #expect(HandshakeType.helloRequest.rawValue == 0)
        #expect(HandshakeType.messageHash.rawValue == 254)
        #expect(AlertDescription.closeNotify.rawValue == 0)
        #expect(AlertDescription.noApplicationProtocol.rawValue == 120)
        #expect(AlertDescription(rawValue: 120) == .noApplicationProtocol)
        #expect("\(AlertDescription(rawValue: 250))" == "Unknown(0xfa)")
    }
}
