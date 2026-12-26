// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Testing
import WebPKI

@testable import TLS

/// The client against `TestServer`: ports of rustls `src/client/test.rs`,
/// plus the TLS 1.3 client checks of rustls `tests/api.rs` that need a
/// misbehaving server.
@Suite struct ClientStateMachineTests {
    /// Runs a handshake against a server with `options` and returns the
    /// error the client reports.
    func handshakeError(
        _ options: TestServer.Options, config: ClientConfig = testClientConfig(), sourceLocation: SourceLocation = #_sourceLocation
    ) -> TLSError? {
        do {
            _ = try ConnectedPair.make(options, config: config)
            Issue.record("handshake succeeded", sourceLocation: sourceLocation)
            return nil
        } catch let error as TLSError {
            return error
        } catch {
            Issue.record("unexpected error \(error)", sourceLocation: sourceLocation)
            return nil
        }
    }

    func clientHello(_ config: ClientConfig = testClientConfig()) throws -> TestServer.ParsedClientHello {
        var client = try ClientConnection(config: config, serverName: try ServerName("localhost"))
        let records = try TestServer.records(client.drain())
        return try TestServer.parseClientHello(Array(records[0].1))
    }

    // MARK: - The ClientHello

    @Test func handshakeCompletes() throws {
        var pair = try ConnectedPair.make()
        #expect(!pair.client.isHandshaking)
        #expect(pair.server.clientFinished)
        #expect(pair.client.negotiatedCipherSuite == .TLS13_AES_128_GCM_SHA256)
        #expect(pair.client.negotiatedKeyExchangeGroup == .x25519)
        #expect(pair.client.peerCertificates?.count == 1)
        try pair.client.send(Array("ping".utf8))
        try pair.server.receive(pair.client.drain())
        #expect(pair.server.receivedApplicationData == Array("ping".utf8))
        pair.client.feed(try pair.server.encrypted(.applicationData, Array("pong".utf8)))
        try pair.client.process()
        #expect(try pair.client.read() == Array("pong".utf8))
    }

    /// `test_no_session_ticket_request_on_tls_1_3`
    @Test func noSessionTicketRequest() throws {
        #expect(!(try clientHello().extensionTypes.contains(ExtensionType.sessionTicket.rawValue)))
    }

    /// `test_no_renegotiation_scsv_on_tls_1_3`
    @Test func noRenegotiationSCSV() throws {
        #expect(!(try clientHello().cipherSuites.contains(0x00ff)))
    }

    /// `test_client_does_not_offer_sha1`
    @Test func doesNotOfferSHA1() throws {
        let schemes = try clientHello().signatureSchemes
        #expect(!schemes.isEmpty)
        #expect(!schemes.contains(SignatureScheme.RSA_PKCS1_SHA1.rawValue))
        #expect(!schemes.contains(SignatureScheme.ECDSA_SHA1_Legacy.rawValue))
    }

    /// `test_key_share_selection`: one share, for the first group.
    @Test func keyShareSelection() throws {
        var config = testClientConfig()
        config.keyExchangeGroups = [.secp384r1, .x25519]
        let hello = try clientHello(config)
        #expect(hello.keyShares.map(\.0) == [.secp384r1])
        #expect(hello.supportedGroups == [NamedGroup.secp384r1.rawValue, NamedGroup.x25519.rawValue])
    }

    @Test func compatibilitySessionIDAndSNI() throws {
        let hello = try clientHello()
        #expect(hello.sessionID.count == 32)
        #expect(hello.serverName == Array("localhost".utf8))
        var config = testClientConfig()
        config.enableSNI = false
        #expect(try clientHello(config).serverName == nil)
    }

    @Test func noSNIForIPAddress() throws {
        var client = try ClientConnection(config: testClientConfig(), serverName: try ServerName("127.0.0.1"))
        let hello = try TestServer.parseClientHello(Array(try TestServer.records(client.drain())[0].1))
        #expect(hello.serverName == nil)
    }

    // MARK: - HelloRetryRequest

    @Test func helloRetryRequestForAnotherGroup() throws {
        var options = TestServer.Options()
        options.helloRetryGroup = .secp256r1
        options.helloRetryCookie = [1, 2, 3, 4]
        let pair = try ConnectedPair.make(options)
        #expect(pair.client.negotiatedKeyExchangeGroup == .secp256r1)
        #expect(pair.server.clientHello.cookie == [1, 2, 3, 4])
        #expect(pair.server.clientHello.keyShares.map(\.0) == [.secp256r1])
    }

    /// `test_client_rejects_hrr_with_varied_session_id`
    @Test func rejectsHelloRetryWithWrongSessionID() {
        var options = TestServer.Options()
        options.helloRetryGroup = .secp256r1
        options.echoSessionID = false
        #expect(handshakeError(options) == .peerMisbehaved(.illegalHelloRetryRequestWithWrongSessionID))
    }

    @Test func rejectsHelloRetryForOfferedGroup() {
        var options = TestServer.Options()
        options.helloRetryGroup = .x25519
        #expect(handshakeError(options) == .peerMisbehaved(.illegalHelloRetryRequestWithOfferedGroup))
    }

    @Test func rejectsHelloRetryForUnofferedGroup() {
        var options = TestServer.Options()
        options.helloRetryGroup = .x448
        #expect(handshakeError(options) == .peerMisbehaved(.illegalHelloRetryRequestWithUnofferedNamedGroup))
    }

    /// The crate reads the cookie as `PayloadU16<NonEmpty>`, so an empty one
    /// fails decoding before the `IllegalHelloRetryRequestWithEmptyCookie`
    /// check can see it.
    @Test func rejectsHelloRetryWithEmptyCookie() {
        var options = TestServer.Options()
        options.helloRetryGroup = .secp256r1
        options.helloRetryCookie = []
        #expect(handshakeError(options) == .invalidMessage(.illegalEmptyValue))
    }

    @Test func rejectsHelloRetryWithUnknownExtension() {
        var options = TestServer.Options()
        options.helloRetryGroup = .secp256r1
        options.helloRetryExtensions = [(0xfaaa, [])]
        // The crate refuses it while decoding (`UnknownHelloRetryRequestExtension`).
        #expect(handshakeError(options) == .invalidMessage(.unknownHelloRetryRequestExtension))
    }

    @Test func rejectsHelloRetryWithDuplicateExtension() {
        var options = TestServer.Options()
        options.helloRetryGroup = .secp256r1
        options.helloRetryExtensions = [(ExtensionType.keyShare.rawValue, u16(NamedGroup.secp256r1.rawValue))]
        // Caught by the generic duplicate check while decoding.
        #expect(handshakeError(options) == .invalidMessage(.duplicateExtension(ExtensionType.keyShare.rawValue)))
    }

    @Test func rejectsSecondHelloRetryRequest() {
        var options = TestServer.Options()
        options.helloRetryGroup = .secp256r1
        // Send a second HRR in place of the real ServerHello.
        options.mutate = { message in
            if message[0] == HandshakeType.serverHello.rawValue, Array(message[6..<38]) != helloRetryRequestRandom {
                let sidLength = Int(message[38])
                var body = Array(message[4..<(4 + 2 + 32 + 1 + sidLength + 3)])
                body.replaceSubrange(2..<34, with: helloRetryRequestRandom)
                body += extensionBlock([
                    (ExtensionType.supportedVersions.rawValue, [0x03, 0x04]),
                    (ExtensionType.cookie.rawValue, [0, 1, 9]),
                ])
                message = handshakeMessage(.serverHello, body)
            }
        }
        let error = handshakeError(options)
        guard case .inappropriateHandshakeMessage = error else {
            Issue.record("expected inappropriateHandshakeMessage, got \(String(describing: error))")
            return
        }
    }

    // MARK: - ServerHello

    @Test func rejectsWrongSessionIDEcho() {
        var options = TestServer.Options()
        options.echoSessionID = false
        #expect(handshakeError(options) == .peerMisbehaved(.serverEchoedCompatibilitySessionID))
    }

    @Test func rejectsUnsolicitedServerHelloExtension() {
        var options = TestServer.Options()
        options.serverHelloExtensions = [(ExtensionType.applicationLayerProtocolNegotiation.rawValue, [0, 3, 2, 0x68, 0x32])]
        #expect(handshakeError(options) == .peerMisbehaved(.unsolicitedServerHelloExtension))
    }

    @Test func rejectsDuplicateServerHelloExtension() {
        var options = TestServer.Options()
        options.serverHelloExtensions = [(ExtensionType.supportedVersions.rawValue, [0x03, 0x04])]
        #expect(handshakeError(options) == .invalidMessage(.duplicateExtension(ExtensionType.supportedVersions.rawValue)))
    }

    @Test func rejectsUnofferedCipherSuite() {
        var options = TestServer.Options()
        options.cipherSuite = .TLS13_AES_256_GCM_SHA384
        var config = testClientConfig()
        config.cipherSuites = [.TLS13_AES_128_GCM_SHA256]
        #expect(handshakeError(options, config: config) == .peerMisbehaved(.selectedUnofferedCipherSuite))
    }

    @Test func rejectsTLS12Downgrade() {
        var options = TestServer.Options()
        // supported_versions selecting TLS 1.2.
        options.mutate = { message in
            if message[0] == HandshakeType.serverHello.rawValue, let i = findExtension(message, .supportedVersions) {
                message[i + 4] = 0x03
                message[i + 5] = 0x03
            }
        }
        // A TLS 1.3-only client: the crate's catch-all arm.
        #expect(handshakeError(options) == .peerIncompatible(.serverDoesNotSupportTLS13))
    }

    @Test func rejectsMissingKeyShare() {
        var options = TestServer.Options()
        options.mutate = { message in
            if message[0] == HandshakeType.serverHello.rawValue { removeExtension(&message, .keyShare) }
        }
        #expect(handshakeError(options) == .peerMisbehaved(.missingKeyShare))
    }

    @Test func rejectsInvalidKeyShare() {
        var options = TestServer.Options()
        options.mutate = { message in
            if message[0] == HandshakeType.serverHello.rawValue, let i = findExtension(message, .keyShare) {
                // All-zero X25519 point.
                for j in (i + 8)..<(i + 8 + 32) { message[j] = 0 }
            }
        }
        #expect(handshakeError(options) == .peerMisbehaved(.invalidKeyShare))
    }

    @Test func rejectsWrongGroupForKeyShare() {
        var options = TestServer.Options()
        options.mutate = { message in
            if message[0] == HandshakeType.serverHello.rawValue, let i = findExtension(message, .keyShare) {
                message[i + 4] = 0x00
                message[i + 5] = 0x17  // secp256r1, but a 32-byte share
            }
        }
        #expect(handshakeError(options) == .peerMisbehaved(.wrongGroupForKeyShare))
    }

    @Test func rejectsNonzeroCompression() {
        var options = TestServer.Options()
        options.mutate = { message in
            if message[0] == HandshakeType.serverHello.rawValue {
                let sidLength = Int(message[38])
                message[38 + 1 + sidLength + 2] = 1
            }
        }
        #expect(handshakeError(options) == .peerMisbehaved(.selectedUnofferedCompression))
    }

    // MARK: - Encrypted flight

    /// `test_client_rejects_protected_change_cipher_spec`
    @Test func rejectsProtectedChangeCipherSpec() throws {
        var client = try ClientConnection(config: testClientConfig(), serverName: try ServerName("localhost"))
        var server = TestServer()
        var flight = try server.respond(to: client.drain())
        // Keep only the ServerHello record, then add an encrypted CCS.
        let first = try TestServer.records(flight)[0]
        flight = Array(flight.prefix(5 + first.1.count))
        server.encrypter = RecordProtection(suite: server.options.cipherSuite, secret: server.serverHandshakeSecret)
        flight += try server.encrypted(.changeCipherSpec, [1])
        client.feed(flight)
        #expect(throws: TLSError.peerMisbehaved(.illegalMiddleboxChangeCipherSpec)) { try client.process() }
    }

    @Test func rejectsDisallowedEncryptedExtension() {
        var options = TestServer.Options()
        options.encryptedExtensions = [(ExtensionType.keyShare.rawValue, [0, 0x1d, 0, 1, 5])]
        #expect(handshakeError(options) == .peerMisbehaved(.disallowedEncryptedExtension))
    }

    @Test func rejectsUnsolicitedEncryptedExtension() {
        var options = TestServer.Options()
        options.encryptedExtensions = [(ExtensionType.applicationLayerProtocolNegotiation.rawValue, [0, 3, 2, 0x68, 0x32])]
        #expect(handshakeError(options) == .peerMisbehaved(.unsolicitedEncryptedExtension))
    }

    @Test func rejectsDuplicateEncryptedExtension() {
        var options = TestServer.Options()
        options.acknowledgeSNI = true
        options.encryptedExtensions = [(ExtensionType.serverName.rawValue, [])]
        #expect(handshakeError(options) == .invalidMessage(.duplicateExtension(ExtensionType.serverName.rawValue)))
    }

    @Test func acceptsSNIAcknowledgement() throws {
        var options = TestServer.Options()
        options.acknowledgeSNI = true
        _ = try ConnectedPair.make(options)
    }

    @Test func negotiatesALPN() throws {
        var options = TestServer.Options()
        options.alpn = Array("h2".utf8)
        var config = testClientConfig()
        config.alpnProtocols = [Array("h2".utf8), Array("http/1.1".utf8)]
        let pair = try ConnectedPair.make(options, config: config)
        #expect(pair.client.alpnProtocol == Array("h2".utf8))
        #expect(pair.server.clientHello.alpn == config.alpnProtocols)
    }

    @Test func rejectsUnofferedALPN() {
        var options = TestServer.Options()
        options.alpn = Array("spdy".utf8)
        var config = testClientConfig()
        config.alpnProtocols = [Array("h2".utf8)]
        #expect(handshakeError(options, config: config) == .peerMisbehaved(.selectedUnofferedApplicationProtocol))
    }

    /// The crate insists on an ALPN answer only over QUIC.
    @Test func acceptsMissingALPN() throws {
        var config = testClientConfig()
        config.alpnProtocols = [Array("h2".utf8)]
        let pair = try ConnectedPair.make(TestServer.Options(), config: config)
        #expect(pair.client.alpnProtocol == nil)
    }

    @Test func rejectsHandshakeMessageOutOfOrder() {
        var options = TestServer.Options()
        options.extraHandshakeAfterEncryptedExtensions = [handshakeMessage(.encryptedExtensions, [0, 0])]
        let error = handshakeError(options)
        guard case .inappropriateHandshakeMessage = error else {
            Issue.record("expected inappropriateHandshakeMessage, got \(String(describing: error))")
            return
        }
    }

    @Test func certificateRequestGetsEmptyCertificate() throws {
        var options = TestServer.Options()
        options.certificateRequest = true
        let pair = try ConnectedPair.make(options)
        // An empty Certificate: type, length 4, context 0, empty list.
        #expect(pair.server.clientCertificate == [HandshakeType.certificate.rawValue, 0, 0, 4, 0, 0, 0, 0])
    }

    @Test func rejectsStatusRequestCertificateExtension() {
        var options = TestServer.Options()
        options.certificateEntryExtensions = [(ExtensionType.statusRequest.rawValue, [1, 0, 0, 1, 0])]
        #expect(handshakeError(options) == .peerMisbehaved(.unsolicitedCertExtension))
    }

    @Test func rejectsEmptyCertificate() {
        var options = TestServer.Options()
        options.chain = []
        #expect(handshakeError(options) == .noCertificatesPresented)
    }

    @Test func rejectsUntrustedCertificate() {
        var options = TestServer.Options()
        options.chain = [readFile(fixturesDirectory + "/openssl/untrusted.der")]
        #expect(handshakeError(options) == .invalidCertificate(.webPKI(.unknownIssuer)))
    }

    @Test func rejectsBadSignature() {
        var options = TestServer.Options()
        options.corruptSignature = true
        #expect(handshakeError(options) == .invalidCertificate(.badSignature))
    }

    @Test func rejectsUnadvertisedSignatureScheme() {
        var options = TestServer.Options()
        options.signatureScheme = SignatureScheme(rawValue: 0x0203)  // ECDSA_SHA1_Legacy
        #expect(handshakeError(options) == .peerMisbehaved(.signedHandshakeWithUnadvertisedSigScheme))
    }

    @Test func rejectsBadFinished() {
        var options = TestServer.Options()
        options.corruptFinished = true
        #expect(handshakeError(options) == .decryptError)
    }

    @Test(arguments: SupportedCipherSuite.all)
    func everyCipherSuite(_ suite: SupportedCipherSuite) throws {
        var options = TestServer.Options()
        options.cipherSuite = suite
        let pair = try ConnectedPair.make(options)
        #expect(pair.client.negotiatedCipherSuite == suite)
    }

    // MARK: - After the handshake

    @Test func keyUpdateFromServer() throws {
        var pair = try ConnectedPair.make()
        pair.client.feed(try pair.server.keyUpdate(requestPeer: true))
        pair.client.feed(try pair.server.encrypted(.applicationData, [1, 2, 3]))
        try pair.client.process()
        #expect(try pair.client.read() == [1, 2, 3])
        // The client answers with its own KeyUpdate, then uses new keys.
        try pair.client.send([4, 5])
        try pair.server.receive(pair.client.drain())
        #expect(pair.server.received.first?.0 == .handshake)
        #expect(pair.server.received.first?.1 == handshakeMessage(.keyUpdate, [0]))
        #expect(pair.server.receivedApplicationData == [4, 5])
    }

    /// At the AES-GCM limit of 2^24 records per key the client updates its
    /// key on its own, as the crate does, before the record that would
    /// reach the limit.
    @Test func keyUpdateAtConfidentialityLimit() throws {
        var pair = try ConnectedPair.make()
        let start: UInt64 = (1 << 24) - 3
        pair.client.encrypter!.sequence = start
        pair.server.decrypter!.sequence = start
        for byte: UInt8 in 1...4 {
            try pair.client.send([byte])
        }
        try pair.server.receive(pair.client.drain())
        #expect(pair.server.receivedApplicationData == [1, 2, 3, 4])
        let types = pair.server.received.map(\.0)
        #expect(types == [.applicationData, .applicationData, .handshake, .applicationData, .applicationData])
        #expect(pair.server.received[2].1 == handshakeMessage(.keyUpdate, [0]))
        #expect(pair.client.encrypter!.sequence == 2)
    }

    @Test func refusesWriteAtHardLimit() throws {
        var options = TestServer.Options()
        options.cipherSuite = .TLS13_CHACHA20_POLY1305_SHA256
        var pair = try ConnectedPair.make(options)
        pair.client.encrypter!.sequence = RecordLimits.seqSoftLimit - 1
        pair.server.decrypter!.sequence = RecordLimits.seqSoftLimit - 1
        try pair.client.send([1])
        try pair.server.receive(pair.client.drain())
        // At the sequence soft limit the key is updated even for ChaCha20,
        // whose own limit is unbounded; the KeyUpdate takes the last number.
        #expect(pair.server.received.map(\.0) == [.handshake, .applicationData])
        #expect(pair.client.encrypter!.sequence == 1)
        pair.client.encrypter!.sequence = RecordLimits.seqHardLimit
        #expect(throws: TLSError.encryptError) { try pair.client.send([3]) }
    }

    /// `test_has_decrypted`: a plain-text alert is read only until the
    /// first record has been decrypted.
    @Test func plaintextAlertOnlyBeforeDecryption() throws {
        var client = try ClientConnection(config: testClientConfig(), serverName: try ServerName("localhost"))
        _ = client.drain()
        client.feed([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, AlertDescription.handshakeFailure.rawValue])
        #expect(throws: TLSError.alertReceived(.handshakeFailure)) { try client.process() }

        var pair = try ConnectedPair.make()
        pair.client.feed([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, AlertDescription.handshakeFailure.rawValue])
        #expect(throws: TLSError.decryptError) { try pair.client.process() }
    }

    @Test func maximumFragmentSize() throws {
        var config = testClientConfig()
        config.maxFragmentSize = 512
        var pair = try ConnectedPair.make(config: config)
        try pair.client.send([UInt8](repeating: 7, count: 5000))
        let out = pair.client.drain()
        let records = try TestServer.records(out)
        #expect(records.count == 11)
        #expect(records.allSatisfy { $0.1.count + 5 <= 512 })
        try pair.server.receive(out)
        #expect(pair.server.receivedApplicationData == [UInt8](repeating: 7, count: 5000))

        config.maxFragmentSize = 31
        #expect(throws: TLSError.badMaxFragmentSize) {
            try ClientConnection(config: config, serverName: try ServerName("localhost"))
        }
    }

    @Test func tooManyKeyUpdateRequests() throws {
        var pair = try ConnectedPair.make()
        for _ in 0..<32 {
            pair.client.feed(try pair.server.keyUpdate(requestPeer: true))
        }
        try pair.client.process()
        pair.client.feed(try pair.server.keyUpdate(requestPeer: true))
        #expect(throws: TLSError.peerMisbehaved(.tooManyKeyUpdateRequests)) { try pair.client.process() }
    }

    @Test func invalidKeyUpdate() throws {
        var pair = try ConnectedPair.make()
        pair.client.feed(try pair.server.encrypted(.handshake, handshakeMessage(.keyUpdate, [2])))
        #expect(throws: TLSError.invalidMessage(.invalidKeyUpdate)) { try pair.client.process() }
    }

    @Test func keyUpdateMustEndRecord() throws {
        var pair = try ConnectedPair.make()
        let update = handshakeMessage(.keyUpdate, [0])
        let partial = handshakeMessage(.newSessionTicket, [0, 0, 0, 1])
        pair.client.feed(try pair.server.encrypted(.handshake, update + Array(partial.prefix(3))))
        #expect(throws: TLSError.peerMisbehaved(.keyEpochWithPendingFragment)) { try pair.client.process() }
    }

    @Test func newSessionTicketIsIgnored() throws {
        var pair = try ConnectedPair.make()
        // lifetime, age_add, nonce, ticket, extensions
        let body: [UInt8] = [0, 0, 0x0e, 0x10] + [1, 2, 3, 4] + [1, 0] + [0, 2, 9, 9] + [0, 0]
        pair.client.feed(try pair.server.encrypted(.handshake, handshakeMessage(.newSessionTicket, body)))
        pair.client.feed(try pair.server.encrypted(.applicationData, [7]))
        try pair.client.process()
        #expect(try pair.client.read() == [7])
    }

    @Test func closeNotify() throws {
        var pair = try ConnectedPair.make()
        pair.client.feed(try pair.server.encrypted(.alert, [1, 0]))
        try pair.client.process()
        #expect(pair.client.hasReceivedCloseNotify)
        pair.client.close()
        try pair.server.receive(pair.client.drain())
        #expect(pair.server.received.last?.0 == .alert)
        #expect(pair.server.received.last?.1 == [1, 0])
    }

    @Test func fatalAlertIsReported() throws {
        var pair = try ConnectedPair.make()
        pair.client.feed(try pair.server.encrypted(.alert, [2, AlertDescription.internalError.rawValue]))
        #expect(throws: TLSError.alertReceived(.internalError)) { try pair.client.process() }
    }

    @Test func tooManyWarningAlerts() throws {
        var pair = try ConnectedPair.make()
        // user_canceled is the only warning TLS 1.3 lets through.
        for _ in 0..<4 {
            pair.client.feed(try pair.server.encrypted(.alert, [1, AlertDescription.userCanceled.rawValue]))
        }
        try pair.client.process()
        pair.client.feed(try pair.server.encrypted(.alert, [1, AlertDescription.userCanceled.rawValue]))
        #expect(throws: TLSError.peerMisbehaved(.tooManyWarningAlertsReceived)) { try pair.client.process() }
    }

    @Test func tooManyEmptyFragments() throws {
        var pair = try ConnectedPair.make()
        for _ in 0..<32 {
            pair.client.feed(try pair.server.encrypted(.applicationData, []))
        }
        try pair.client.process()
        pair.client.feed(try pair.server.encrypted(.applicationData, []))
        #expect(throws: TLSError.peerMisbehaved(.tooManyEmptyFragments)) { try pair.client.process() }
    }

    @Test func eofWithoutCloseNotify() throws {
        var pair = try ConnectedPair.make()
        #expect(throws: TLSError.unexpectedEOF) { try pair.client.receivedEOF() }
    }

    @Test func dataSentBeforeHandshakeCompletes() throws {
        var client = try ClientConnection(config: testClientConfig(), serverName: try ServerName("localhost"))
        try client.send(Array("early".utf8))
        var server = TestServer()
        client.feed(try server.respond(to: client.drain()))
        try client.process()
        try server.receive(client.drain())
        #expect(server.receivedApplicationData == Array("early".utf8))
    }

    @Test func exporterMatchesServer() throws {
        let pair = try ConnectedPair.make()
        let a = try pair.client.exportKeyingMaterial(label: Array("EXPORTER-test".utf8), context: [1], length: 20)
        let b = try pair.client.exportKeyingMaterial(label: Array("EXPORTER-test".utf8), context: nil, length: 20)
        #expect(a.count == 20)
        #expect(a != b)
        #expect(throws: TLSError.handshakeNotComplete) {
            let client = try ClientConnection(config: testClientConfig(), serverName: try ServerName("localhost"))
            _ = try client.exportKeyingMaterial(label: [], context: nil, length: 1)
        }
    }
}

/// The offset of extension `type` in a ServerHello message, if present.
func findExtension(_ message: [UInt8], _ type: ExtensionType) -> Int? {
    let sidLength = Int(message[38])
    var i = 38 + 1 + sidLength + 3 + 2
    while i + 4 <= message.count {
        let t = UInt16(message[i]) << 8 | UInt16(message[i + 1])
        let n = Int(message[i + 2]) << 8 | Int(message[i + 3])
        if t == type.rawValue { return i }
        i += 4 + n
    }
    return nil
}

/// Removes extension `type` from a ServerHello message, fixing lengths.
func removeExtension(_ message: inout [UInt8], _ type: ExtensionType) {
    guard let i = findExtension(message, type) else { return }
    let n = 4 + (Int(message[i + 2]) << 8 | Int(message[i + 3]))
    message.removeSubrange(i..<(i + n))
    let sidLength = Int(message[38])
    let extLengthAt = 38 + 1 + sidLength + 3
    let extLength = (Int(message[extLengthAt]) << 8 | Int(message[extLengthAt + 1])) - n
    message[extLengthAt] = UInt8(extLength >> 8)
    message[extLengthAt + 1] = UInt8(extLength & 0xff)
    let body = message.count - 4
    message[1] = UInt8(body >> 16)
    message[2] = UInt8(body >> 8 & 0xff)
    message[3] = UInt8(body & 0xff)
}
