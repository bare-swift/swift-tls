// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Testing

@testable import TLS

/// Ports of the decoding tests in rustls `src/msgs/handshake_test.rs` for
/// the messages a TLS 1.3 client reads. The crate's tests that encode
/// messages this client only reads, or that cover TLS 1.2 and the server's
/// side, are listed in EXCEPTIONS.md.
@Suite struct HandshakeCodecTests {
    func read<T>(_ bytes: [UInt8], _ parse: (inout Reader) throws(InvalidMessage) -> T) throws(InvalidMessage) -> T {
        // The crate's `read_bytes`: the value must use every byte.
        var r = Reader(bytes)
        let value = try parse(&r)
        try r.expectEmpty("read_bytes")
        return value
    }

    // MARK: - Random and session ID

    @Test func rejectsShortRandom() {
        #expect(throws: InvalidMessage.self) { try read([UInt8](repeating: 1, count: 31)) { r throws(InvalidMessage) in try r.random() } }
    }

    @Test func readsRandom() throws {
        var r = Reader([UInt8](repeating: 1, count: 32))
        #expect(try r.random() == [UInt8](repeating: 1, count: 32))
        #expect(!r.anyLeft)
    }

    @Test func rejectsTruncatedSessionID() {
        #expect(throws: InvalidMessage.self) { try read([UInt8](repeating: 32, count: 32)) { r throws(InvalidMessage) in try r.sessionID() } }
    }

    @Test func rejectsSessionIDWithBadLength() {
        #expect(throws: InvalidMessage.self) { try read([UInt8](repeating: 33, count: 33)) { r throws(InvalidMessage) in try r.sessionID() } }
    }

    @Test func sessionIDsWithDifferentLengthsAreUnequal() throws {
        let a = try read([1, 1]) { r throws(InvalidMessage) in try r.sessionID() }
        let b = try read([2, 1, 2]) { r throws(InvalidMessage) in try r.sessionID() }
        #expect(a != b)
    }

    @Test func acceptsShortAndEmptySessionID() throws {
        var r = Reader([1, 1])
        #expect(try r.sessionID() == [1])
        #expect(!r.anyLeft)
        r = Reader([0])
        #expect(try r.sessionID() == [])
        #expect(!r.anyLeft)
    }

    // MARK: - Extensions with unparsed bytes or duplicates

    @Test func refusesServerExtensionWithUnparsedBytes() {
        // ec_point_formats: [0xf8, 0x01] then a stray 0x02.
        let bytes: [UInt8] = [0x00, 0x08, 0x00, 0x0b, 0x00, 0x04, 0x02, 0xf8, 0x01, 0x02]
        #expect(throws: InvalidMessage.trailingData("ServerExtensions")) {
            try read(bytes) { r throws(InvalidMessage) in try ServerExtensions.read(&r) }
        }
    }

    func certificateWithEntryExtensions(_ exts: [UInt8]) -> [UInt8] {
        // context, one entry: cert [1], then the extensions block.
        let entry: [UInt8] = [0, 0, 1, 1] + exts
        return [0] + u24(entry.count) + entry
    }

    @Test func refusesCertificateExtensionWithUnparsedBytes() {
        let exts: [UInt8] = [0x00, 0x0a, 0x00, 0x05, 0x00, 0x06, 0x01, 0x00, 0x00, 0x01, 0xcc, 0x01]
        #expect(throws: InvalidMessage.trailingData("CertificateExtensions")) {
            try read(certificateWithEntryExtensions(exts)) { r throws(InvalidMessage) in try CertificatePayloadTLS13.read(&r) }
        }
    }

    /// The crate's input also leaves a stray byte after the extension; the
    /// crate decodes each extension as it goes and reports the status type
    /// first, where this port reads the list first and reports the stray
    /// byte. The status type check is tested without it.
    @Test func refusesCertificateExtensionWithUnknownStatusType() {
        let exts: [UInt8] = [0x00, 0x07, 0x00, 0x05, 0x00, 0x03, 0x99, 0x00, 0x00]
        #expect(throws: InvalidMessage.invalidCertificateStatusType) {
            try read(certificateWithEntryExtensions(exts)) { r throws(InvalidMessage) in try CertificatePayloadTLS13.read(&r) }
        }
        let crate: [UInt8] = [0x00, 0x08, 0x00, 0x05, 0x00, 0x03, 0x99, 0x00, 0x00, 0x00]
        #expect(throws: InvalidMessage.self) {
            try read(certificateWithEntryExtensions(crate)) { r throws(InvalidMessage) in try CertificatePayloadTLS13.read(&r) }
        }
    }

    @Test func refusesUnknownCertificateExtension() {
        let exts: [UInt8] = [0x00, 0x04, 0x00, 0x99, 0x00, 0x00]
        #expect(throws: InvalidMessage.unknownCertificateExtension) {
            try read(certificateWithEntryExtensions(exts)) { r throws(InvalidMessage) in try CertificatePayloadTLS13.read(&r) }
        }
    }

    @Test func refusesCertificateRequestExtensionWithUnparsedBytes() {
        let bytes: [UInt8] = [0] + [0x00, 0x09, 0x00, 0x0d, 0x00, 0x05, 0x00, 0x02, 0x01, 0x02, 0xff]
        #expect(throws: InvalidMessage.trailingData("CertificateRequestExtensions")) {
            try read(bytes) { r throws(InvalidMessage) in try CertificateRequestTLS13.read(&r) }
        }
    }

    @Test func refusesCertificateRequestExtensionWithDuplicate() {
        let bytes: [UInt8] = [0] + [0x00, 0x08, 0x00, 0x99, 0x00, 0x00, 0x00, 0x99, 0x00, 0x00]
        #expect(throws: InvalidMessage.duplicateExtension(0x0099)) {
            try read(bytes) { r throws(InvalidMessage) in try CertificateRequestTLS13.read(&r) }
        }
    }

    func newSessionTicket(_ exts: [UInt8]) -> [UInt8] {
        [0, 0, 0, 1] + [0, 0, 0, 2] + [1, 9] + [0, 1, 7] + exts
    }

    @Test func refusesNewSessionTicketExtensionWithUnparsedBytes() {
        #expect(throws: InvalidMessage.trailingData("NewSessionTicketExtensions")) {
            try read(newSessionTicket([0x00, 0x09, 0x00, 0x2a, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01])) {
                r throws(InvalidMessage) in try NewSessionTicketTLS13.read(&r)
            }
        }
    }

    @Test func refusesNewSessionTicketExtensionWithDuplicate() {
        #expect(throws: InvalidMessage.duplicateExtension(0x0099)) {
            try read(newSessionTicket([0x00, 0x08, 0x00, 0x99, 0x00, 0x00, 0x00, 0x99, 0x00, 0x00])) {
                r throws(InvalidMessage) in try NewSessionTicketTLS13.read(&r)
            }
        }
    }

    // MARK: - Truncation

    /// The crate's `sample_hello_retry_request` extensions.
    let helloRetryExtensions = extensionBlock([
        (ExtensionType.keyShare.rawValue, u16(NamedGroup.x25519.rawValue)),
        (ExtensionType.cookie.rawValue, [0, 1, 0]),
        (ExtensionType.supportedVersions.rawValue, [0x03, 0x03]),
        (ExtensionType.encryptedClientHello.rawValue, [1, 2, 3]),
    ])

    /// The crate's `sample_server_hello_payload` extensions.
    let serverExtensions = extensionBlock([
        (ExtensionType.ecPointFormats.rawValue, [1, 0]),
        (ExtensionType.serverName.rawValue, []),
        (ExtensionType.sessionTicket.rawValue, []),
        (ExtensionType.renegotiationInfo.rawValue, [1, 0]),
        (ExtensionType.applicationLayerProtocolNegotiation.rawValue, [0, 2, 1, 0]),
        (ExtensionType.keyShare.rawValue, u16(NamedGroup.x25519.rawValue) + [0, 3, 1, 2, 3]),
        (ExtensionType.preSharedKey.rawValue, [0, 3]),
        (ExtensionType.earlyData.rawValue, []),
        (ExtensionType.encryptedClientHello.rawValue, [0, 0]),
        (ExtensionType.extendedMasterSecret.rawValue, []),
        (ExtensionType.statusRequest.rawValue, []),
        (ExtensionType.supportedVersions.rawValue, [0x03, 0x03]),
        (ExtensionType.transportParameters.rawValue, [1, 2, 3]),
        (ExtensionType.clientCertificateType.rawValue, [2]),
        (ExtensionType.serverCertificateType.rawValue, [2]),
    ])

    func helloRetryRequest(_ exts: [UInt8]) -> [UInt8] {
        handshakeMessage(.serverHello, [0x03, 0x03] + helloRetryRequestRandom + [0] + [0, 0] + [0] + exts)
    }

    func serverHello(_ exts: [UInt8]) -> [UInt8] {
        handshakeMessage(.serverHello, [0x03, 0x03] + [UInt8](repeating: 0, count: 32) + [0] + [0, 0] + [0] + exts)
    }

    @Test func samplesDecode() throws {
        _ = try readHandshakeMessage(helloRetryRequest(helloRetryExtensions)[...])
        _ = try readHandshakeMessage(serverHello(serverExtensions)[...])
        for message in allTLS13Messages {
            _ = try readHandshakeMessage(message[...])
        }
    }

    /// `test_truncated_hello_retry_extension_is_detected`
    @Test func truncatedHelloRetryExtensionIsDetected() {
        var enc = helloRetryExtensions
        for l in 0..<enc.count {
            #expect(throws: InvalidMessage.self) { try readHandshakeMessage(helloRetryRequest(Array(enc[..<l]))[...]) }
        }
        for l in 0..<(enc.count - 4) {
            enc[0] = UInt8(l >> 8)
            enc[1] = UInt8(l & 0xff)
            #expect(throws: InvalidMessage.self) { try readHandshakeMessage(helloRetryRequest(enc)[...]) }
        }
    }

    /// `test_truncated_server_extension_is_detected`
    @Test func truncatedServerExtensionIsDetected() {
        var enc = serverExtensions
        for l in 0..<enc.count {
            #expect(throws: InvalidMessage.self) {
                try read(Array(enc[..<l])) { r throws(InvalidMessage) in try ServerExtensions.read(&r) }
            }
        }
        for l in 0..<(enc.count - 4) {
            enc[0] = UInt8(l >> 8)
            enc[1] = UInt8(l & 0xff)
            #expect(throws: InvalidMessage.self) {
                try read(enc) { r throws(InvalidMessage) in try ServerExtensions.read(&r) }
            }
        }
    }

    /// The crate's `all_tls13_handshake_payloads`, for the types a client
    /// reads.
    var allTLS13Messages: [[UInt8]] {
        let entry: [UInt8] = u24(3) + [3, 4, 5] + extensionBlock([
            (ExtensionType.statusRequest.rawValue, [1] + u24(3) + [1, 2, 3])
        ])
        let certificate: [UInt8] = [3, 1, 2, 3] + u24(entry.count) + entry
        let certificateRequest: [UInt8] = [3, 1, 2, 3] + extensionBlock([
            (ExtensionType.signatureAlgorithms.rawValue, [0, 2, 0x04, 0x03]),
            (ExtensionType.certificateAuthorities.rawValue, [0, 5, 0, 3, 1, 2, 3]),
            (ExtensionType.compressCertificate.rawValue, [2, 0, 1]),
        ])
        let ticket: [UInt8] =
            [0, 0, 0, 123] + [0, 0, 0x04, 0xd2] + [3, 1, 2, 3] + [0, 3, 4, 5, 6]
            + extensionBlock([(ExtensionType.earlyData.rawValue, [0, 0, 0x04, 0xd2])])
        return [
            handshakeMessage(.helloRequest, []),
            helloRetryRequest(helloRetryExtensions),
            serverHello(serverExtensions),
            handshakeMessage(.certificate, certificate),
            handshakeMessage(.certificateRequest, certificateRequest),
            handshakeMessage(.certificateVerify, [0x04, 0x03, 0, 3, 1, 2, 3]),
            handshakeMessage(.serverHelloDone, []),
            handshakeMessage(.newSessionTicket, ticket),
            handshakeMessage(.encryptedExtensions, serverExtensions),
            handshakeMessage(.keyUpdate, [1]),
            handshakeMessage(.keyUpdate, [0]),
            handshakeMessage(.finished, [1, 2, 3]),
            handshakeMessage(HandshakeType(rawValue: 99), [1, 2, 3]),
        ]
    }

    /// `can_detect_truncation_of_all_tls13_handshake_payloads`
    @Test func detectsTruncationOfAllMessages() {
        for message in allTLS13Messages {
            var enc = message
            for l in 0..<enc.count {
                #expect(throws: InvalidMessage.self, "outer \(enc[0]) at \(l)") { try readHandshakeMessage(enc[..<l]) }
            }
            for l in 0..<(enc.count - 4) {
                enc[1] = UInt8(l >> 16)
                enc[2] = UInt8(l >> 8 & 0xff)
                enc[3] = UInt8(l & 0xff)
                let type = HandshakeType(rawValue: enc[0])
                // As in the crate: a ServerHello cut right after the
                // compression method has no extensions, which is legal;
                // Finished and unknown types are opaque.
                if (type == .serverHello && l == 38) || type == .finished || type == HandshakeType(rawValue: 99) {
                    continue
                }
                #expect(throws: InvalidMessage.self, "inner \(enc[0]) at \(l)") { try readHandshakeMessage(enc[...]) }
            }
        }
    }

    /// `cannot_read_message_hash_from_network`
    @Test func cannotReadMessageHash() {
        #expect(throws: InvalidMessage.self) { try readHandshakeMessage(handshakeMessage(.messageHash, [1, 2, 3])[...]) }
    }

    /// `cannot_decode_huge_certificate`. The crate's bytes are a TLS 1.2
    /// certificate chain (its version-less `read`); this is the same limit
    /// on a TLS 1.3 Certificate: entries of exactly 64 KiB decode, one more
    /// byte doesn't.
    @Test func cannotDecodeHugeCertificate() throws {
        func message(entriesLength: Int) -> [UInt8] {
            let entry = u24(entriesLength - 5) + [UInt8](repeating: 0, count: entriesLength - 5) + [0, 0]
            let body = [0] + u24(entry.count) + entry
            return [HandshakeType.certificate.rawValue] + u24(body.count) + body
        }
        _ = try readHandshakeMessage(message(entriesLength: 0x10000)[...])
        #expect(throws: InvalidMessage.certificatePayloadTooLarge) {
            try readHandshakeMessage(message(entriesLength: 0x10001)[...])
        }
    }

    /// `can_decode_server_hello_from_api_devicecheck_apple_com`
    @Test func decodesServerHelloFromAppleDeviceCheck() throws {
        let data = readFile(fixturesDirectory + "/rustls/hello-api.devicecheck.apple.com.bin")
        _ = try readHandshakeMessage(data[...])
    }
}
