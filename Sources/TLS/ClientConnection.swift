// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import WebPKI

/// A TLS 1.3 client connection, without I/O. The crate's `ClientConnection`
/// and its `tls13` client state machine.
///
/// The connection never touches a socket. Feed it the bytes that arrive,
/// call ``process()`` (or ``read(maxBytes:)``), and send whatever
/// ``write(into:maxBytes:)`` gives back:
///
/// ```swift
/// var tls = try ClientConnection(config: config, serverName: try ServerName("example.com"))
/// try tls.send(Array("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8))
/// var out: [UInt8] = []
/// while true {
///     out.removeAll(keepingCapacity: true)
///     tls.write(into: &out)
///     try socket.write(out)
///     tls.feed(try socket.read())
///     let plaintext = try tls.read()
///     ...
/// }
/// ```
///
/// Plain text passed to ``send(_:)`` before the handshake finishes is held
/// and sent as soon as it can be.
public struct ClientConnection: Sendable {
    // MARK: Configuration and negotiated state

    let config: ClientConfig
    /// The name the server's certificate is checked against.
    public let serverName: ServerName

    /// The cipher suite in use, once the ServerHello has been processed.
    public private(set) var negotiatedCipherSuite: SupportedCipherSuite?
    /// The key exchange group used, once the ServerHello has been processed.
    public private(set) var negotiatedKeyExchangeGroup: NamedGroup?
    /// The ALPN protocol the server chose, if any.
    public private(set) var alpnProtocol: [UInt8]?
    /// The server's certificate chain, end entity first, once verified.
    public private(set) var peerCertificates: [[UInt8]]?
    /// True once the server has sent close_notify. ``read(maxBytes:)``
    /// returns what was buffered before it, then nothing.
    public private(set) var hasReceivedCloseNotify = false
    /// True whether or not the handshake has failed, until it completes.
    public var isHandshaking: Bool {
        if case .traffic = state { return false }
        return true
    }
    /// Whether a HelloRetryRequest was answered.
    public private(set) var handshakeKind: HandshakeKind?

    /// How the handshake went. The crate's `HandshakeKind`, without
    /// resumption.
    public enum HandshakeKind: Sendable, Hashable {
        case full
        case fullWithHelloRetryRequest
    }

    // MARK: Handshake state

    enum State: Sendable {
        case expectServerHelloOrHelloRetryRequest
        case expectServerHello
        case expectEncryptedExtensions
        case expectCertificateOrCertificateRequest
        case expectCertificate(clientAuthContext: [UInt8]?)
        case expectCertificateVerify(chain: [[UInt8]], ocsp: [UInt8], clientAuthContext: [UInt8]?)
        case expectFinished(clientAuthContext: [UInt8]?)
        case traffic
        case failed(TLSError)
    }

    var state: State = .expectServerHelloOrHelloRetryRequest
    var hello: ClientHello
    var sentExtensions: Set<ExtensionType>
    var keyShare: ActiveKeyExchange
    var offeredGroups: [NamedGroup]
    var transcript = Transcript()
    var keySchedule: KeySchedule?
    var clientHandshakeSecret: [UInt8] = []
    var serverHandshakeSecret: [UInt8] = []
    var clientTrafficSecret: [UInt8] = []
    var serverTrafficSecret: [UInt8] = []
    var exporterSecret: [UInt8] = []
    var sentFakeCCS = false
    /// Replaces the second ClientHello and its key share, for replaying
    /// RFC 8448 traces.
    var testRetry: (hello: [UInt8], keyShare: ActiveKeyExchange)?

    // MARK: Record layer state

    var incoming: [UInt8] = []
    var outgoing: [UInt8] = []
    var received: [UInt8] = []
    var pendingPlaintext: [UInt8] = []
    var joiner = HandshakeJoiner()
    var decrypter: RecordProtection?
    var encrypter: RecordProtection?
    var hasDecrypted = false
    var sentFatalAlert = false
    var hasSentCloseNotify = false
    var consecutiveEmptyFragments = 0
    var allowedWarningAlerts = 4
    var allowedKeyUpdateRequests = 32
    var allowedMiddleboxCCS = 2
    var queuedKeyUpdate = false
    var mayReceiveApplicationData: Bool { if case .traffic = state { return true } else { return false } }

    // MARK: - Public API

    /// Starts a connection to `serverName`, queueing the ClientHello.
    public init(config: ClientConfig, serverName: ServerName) throws(TLSError) {
        try config.validate()
        var random = [UInt8](repeating: 0, count: 32)
        var sessionID = [UInt8](repeating: 0, count: 32)
        var rng = SystemRandomNumberGenerator()
        for i in 0..<32 {
            random[i] = rng.next()
            sessionID[i] = rng.next()
        }
        try self.init(
            config: config, serverName: serverName, random: random, sessionID: sessionID,
            keyShare: config.keyExchangeGroups[0].start())
    }

    /// Starts a connection with fixed randomness, for tests.
    init(
        config: ClientConfig, serverName: ServerName, random: [UInt8], sessionID: [UInt8], keyShare: ActiveKeyExchange
    ) throws(TLSError) {
        try config.validate()
        self.config = config
        self.serverName = serverName
        self.keyShare = keyShare
        self.offeredGroups = config.keyExchangeGroups.map(\.name)
        var sni: String?
        if config.enableSNI, case .dnsName(let name) = serverName {
            var host = name.rawValue
            // RFC 6066: "without a trailing dot".
            if host.hasSuffix(".") { host.removeLast() }
            sni = host
        }
        hello = ClientHello(
            random: random,
            sessionID: sessionID,
            cipherSuites: config.cipherSuites.map(\.suite),
            serverName: sni,
            namedGroups: offeredGroups,
            signatureSchemes: config.verifier.supportedSchemes,
            alpnProtocols: config.alpnProtocols,
            keyShares: [KeyShareEntry(group: keyShare.group, payload: keyShare.publicKey)],
            cookie: nil)
        var sent: Set<ExtensionType> = [.ellipticCurves, .signatureAlgorithms, .supportedVersions, .keyShare]
        if sni != nil { sent.insert(.serverName) }
        if !config.alpnProtocols.isEmpty { sent.insert(.applicationLayerProtocolNegotiation) }
        sentExtensions = sent
        sendClientHello(recordVersion: .tlsV1_0)
    }

    /// Starts a connection that sends `rawClientHello` (a whole handshake
    /// message) instead of building one, for replaying RFC 8448 traces.
    init(
        config: ClientConfig, serverName: ServerName, rawClientHello: [UInt8], keyShare: ActiveKeyExchange
    ) throws(TLSError) {
        let (random, sessionID, types) = Self.parseRawClientHello(rawClientHello)
        try self.init(config: config, serverName: serverName, random: random, sessionID: sessionID, keyShare: keyShare)
        sentExtensions = types
        outgoing = []
        transcript = Transcript()
        transcript.add(rawClientHello)
        sendPlain(.handshake, rawClientHello[...], version: .tlsV1_0)
    }

    static func parseRawClientHello(_ m: [UInt8]) -> (random: [UInt8], sessionID: [UInt8], types: Set<ExtensionType>) {
        var r = Reader(m)
        _ = try? r.u8()
        _ = try? r.u24()
        _ = try? r.u16()
        let random = (try? r.random()) ?? []
        let sid = (try? r.sessionID()) ?? []
        _ = try? r.payload(.u16)
        _ = try? r.payload(.u8)
        var types: Set<ExtensionType> = []
        if var exts = try? r.lengthPrefixed(.u16) {
            while exts.anyLeft, let t = try? exts.u16(), (try? exts.payload(.u16)) != nil {
                types.insert(ExtensionType(rawValue: t))
            }
        }
        return (random, sid, types)
    }

    /// Adds bytes received from the server.
    public mutating func feed(_ bytes: some Sequence<UInt8>) {
        incoming.append(contentsOf: bytes)
    }

    /// Processes every complete record fed so far: advances the handshake
    /// and buffers application data for ``read(maxBytes:)``.
    ///
    /// After an error, the connection has queued an alert (where the
    /// protocol calls for one) and every later call throws the same error.
    public mutating func process() throws(TLSError) {
        if case .failed(let error) = state { throw error }
        do {
            try processRecords()
        } catch {
            state = .failed(error)
            throw error
        }
    }

    /// Processes input, then returns up to `maxBytes` of application data.
    /// Returns an empty array when no data is ready.
    public mutating func read(maxBytes: Int = .max) throws(TLSError) -> [UInt8] {
        if received.isEmpty { try process() }
        let n = min(maxBytes, received.count)
        defer { received.removeFirst(n) }
        return Array(received.prefix(n))
    }

    /// Queues application data. Before the handshake completes it is held
    /// and sent once the client's Finished has gone out.
    public mutating func send(_ plaintext: some Sequence<UInt8>) throws(TLSError) {
        if case .failed(let error) = state { throw error }
        if hasSentCloseNotify { throw .connectionClosed }
        let bytes = Array(plaintext)
        if case .traffic = state {
            try sendEncrypted(.applicationData, bytes[...])
        } else {
            pendingPlaintext.append(contentsOf: bytes)
        }
    }

    /// Whether there are TLS bytes waiting to be written.
    public var hasPendingOutput: Bool { !outgoing.isEmpty }

    /// Moves up to `maxBytes` of queued TLS bytes to `output`. Returns the
    /// number moved.
    @discardableResult
    public mutating func write(into output: inout [UInt8], maxBytes: Int = .max) -> Int {
        let n = min(maxBytes, outgoing.count)
        output.append(contentsOf: outgoing.prefix(n))
        outgoing.removeFirst(n)
        return n
    }

    /// Queues a close_notify alert. No more data can be sent afterwards.
    public mutating func close() {
        guard !sentFatalAlert else { return }
        sentFatalAlert = true
        hasSentCloseNotify = true
        queueAlert(level: 1, .closeNotify)
    }

    /// Tells the connection the transport has reached end of stream.
    /// Throws ``TLSError/unexpectedEOF`` if the server didn't send
    /// close_notify first, which may mean the data was truncated.
    public mutating func receivedEOF() throws(TLSError) {
        try process()
        if !hasReceivedCloseNotify { throw .unexpectedEOF }
    }

    /// Asks the server to update its keys, and updates ours (RFC 8446
    /// § 4.6.3).
    public mutating func requestKeyUpdate() throws(TLSError) {
        guard case .traffic = state else { throw .handshakeNotComplete }
        try sendEncrypted(.handshake, handshakeMessage(.keyUpdate, [1])[...])
        updateEncrypter()
    }

    /// Derives keying material for another protocol (RFC 8446 § 7.5).
    public func exportKeyingMaterial(label: [UInt8], context: [UInt8]?, length: Int) throws(TLSError) -> [UInt8] {
        guard case .traffic = state, let ks = keySchedule else { throw .handshakeNotComplete }
        // HKDF-Expand makes at most 255 blocks. The crate also lets a label
        // longer than an HkdfLabel can hold wrap its length byte; refuse it.
        guard length <= 255 * ks.hash.outputLength, label.count <= 255 - 6 else {
            throw .general("exporting too much")
        }
        return ks.exportKeyingMaterial(exporterSecret: exporterSecret, label: label, context: context, length: length)
    }

    // MARK: - Sending

    mutating func sendClientHello(recordVersion: ProtocolVersion) {
        let message = handshakeMessage(.clientHello, hello.encode())
        transcript.add(message)
        sendPlain(.handshake, message[...], version: recordVersion)
    }

    mutating func sendPlain(_ type: ContentType, _ bytes: ArraySlice<UInt8>, version: ProtocolVersion = .tlsV1_2) {
        var rest = bytes
        repeat {
            let chunk = rest.prefix(config.fragmentLength)
            rest = rest.dropFirst(chunk.count)
            var w = Writer()
            w.u8(type.rawValue)
            w.u16(version.rawValue)
            w.payload(.u16, chunk)
            outgoing.append(contentsOf: w.bytes)
        } while !rest.isEmpty
    }

    mutating func sendEncrypted(_ type: ContentType, _ bytes: ArraySlice<UInt8>) throws(TLSError) {
        guard encrypter != nil else { throw .encryptError }
        let fragment = config.fragmentLength - 1 - AEADAlgorithm.tagLength
        var rest = bytes
        if type == .applicationData, case .traffic = state {
            // The crate's `write_plaintext`: check the record limit for the
            // last fragment before encrypting any, so a write crossing it
            // isn't sent in part.
            let records = UInt64(max(1, (bytes.count + fragment - 1) / fragment))
            if encrypter!.preEncryptAction(records - 1) == .refuse { throw .encryptError }
        }
        repeat {
            if type == .applicationData, case .traffic = state, encrypter!.sequence > 0,
                encrypter!.preEncryptAction(1) != .nothing
            {
                // The KeyUpdate takes the last record the current key allows.
                try sendEncrypted(.handshake, handshakeMessage(.keyUpdate, [0])[...])
                updateEncrypter()
            }
            let chunk = rest.prefix(fragment)
            rest = rest.dropFirst(chunk.count)
            outgoing.append(contentsOf: try encrypter!.seal(type: type, chunk))
        } while !rest.isEmpty
    }

    /// Queues an alert, encrypted when keys are in place.
    mutating func queueAlert(level: UInt8, _ description: AlertDescription) {
        let body: [UInt8] = [level, description.rawValue]
        if encrypter != nil {
            try? sendEncrypted(.alert, body[...])
        } else {
            sendPlain(.alert, body[...])
        }
    }

    /// Queues a fatal alert and returns `error`, for `throw`. The crate's
    /// `send_fatal_alert`.
    mutating func fatal(_ description: AlertDescription, _ error: TLSError) -> TLSError {
        if !sentFatalAlert {
            queueAlert(level: 2, description)
            sentFatalAlert = true
        }
        return error
    }

    mutating func emitFakeCCS() {
        guard !sentFakeCCS else { return }
        sentFakeCCS = true
        sendPlain(.changeCipherSpec, [1][...])
    }

    // MARK: - Receiving records

    mutating func processRecords() throws(TLSError) {
        while true {
            if let message = try nextHandshakeMessage() {
                try handleHandshake(message)
                continue
            }
            if hasReceivedCloseNotify { return }
            guard let (record, used) = try nextRecord() else { return }
            incoming.removeFirst(used)
            try handleRecord(record)
        }
    }

    mutating func nextHandshakeMessage() throws(TLSError) -> [UInt8]? {
        do {
            return try joiner.next()
        } catch {
            throw fatal(.decodeError, .invalidMessage(error))
        }
    }

    mutating func nextRecord() throws(TLSError) -> (OpaqueRecord, Int)? {
        do {
            guard let (record, used) = try readRecord(incoming[...]) else { return nil }
            // Copy the payload out so `incoming` can be trimmed.
            return (OpaqueRecord(type: record.type, version: record.version, payload: Array(record.payload)[...]), used)
        } catch {
            throw fatal(.decodeError, .invalidMessage(error))
        }
    }

    mutating func handleRecord(_ record: OpaqueRecord) throws(TLSError) {
        var type = record.type
        var payload: [UInt8]

        // Which records may be plain text: CCS always; an alert only before
        // anything has decrypted and only if it is alert-sized.
        let allowedPlaintext =
            record.type == .changeCipherSpec
            || (record.type == .alert && !hasDecrypted && record.payload.count <= 2)
        if decrypter == nil || (allowedPlaintext && joiner.isAligned) {
            payload = Array(record.payload)
        } else {
            if decrypter!.sequence == RecordLimits.seqSoftLimit { close() }
            do {
                (type, payload) = try decrypter!.open(record.payload)
            } catch .decryptError {
                throw fatal(.badRecordMac, .decryptError)
            } catch .peerSentOversizedRecord {
                throw fatal(.recordOverflow, .peerSentOversizedRecord)
            } catch .peerMisbehaved(.illegalMiddleboxChangeCipherSpec) {
                throw fatal(.unexpectedMessage, .peerMisbehaved(.illegalMiddleboxChangeCipherSpec))
            } catch {
                throw error
            }
            hasDecrypted = true
        }

        if !joiner.isAligned && type != .handshake {
            throw .peerMisbehaved(.messageInterleavedWithHandshakeMessage)
        }

        if payload.isEmpty {
            if consecutiveEmptyFragments == RecordLimits.allowedConsecutiveEmptyFragments {
                throw .peerMisbehaved(.tooManyEmptyFragments)
            }
            consecutiveEmptyFragments += 1
        } else {
            consecutiveEmptyFragments = 0
        }

        switch type {
        case .handshake:
            joiner.add(payload)
        case .changeCipherSpec where !mayReceiveApplicationData:
            // Middlebox compatibility CCS (RFC 8446 § 5): dropped.
            guard payload == [1] else {
                throw fatal(.unexpectedMessage, .peerMisbehaved(.illegalMiddleboxChangeCipherSpec))
            }
            if allowedMiddleboxCCS == 0 { throw .peerMisbehaved(.illegalMiddleboxChangeCipherSpec) }
            allowedMiddleboxCCS -= 1
        case .alert:
            try handleAlert(payload)
        case .applicationData where mayReceiveApplicationData:
            allowedKeyUpdateRequests = 32
            received.append(contentsOf: payload)
        case .changeCipherSpec, .applicationData:
            if case .traffic = state {
                throw fatal(
                    .unexpectedMessage, .inappropriateMessage(expected: [.applicationData, .handshake], got: type))
            }
            throw fatal(.unexpectedMessage, .inappropriateMessage(expected: [.handshake], got: type))
        default:
            throw fatal(.unexpectedMessage, .inappropriateMessage(expected: [.handshake], got: type))
        }
    }

    /// The crate's `CommonState::process_alert`.
    mutating func handleAlert(_ payload: [UInt8]) throws(TLSError) {
        guard payload.count >= 2 else { throw fatal(.decodeError, .invalidMessage(.missingData("AlertDescription"))) }
        guard payload.count == 2 else { throw fatal(.decodeError, .invalidMessage(.trailingData("AlertMessagePayload"))) }
        let level = payload[0]
        let description = AlertDescription(rawValue: payload[1])
        guard level == 1 || level == 2 else { throw fatal(.illegalParameter, .alertReceived(description)) }
        if mayReceiveApplicationData && description == .closeNotify {
            hasReceivedCloseNotify = true
            return
        }
        if level == 1 {
            if allowedWarningAlerts == 0 { throw .peerMisbehaved(.tooManyWarningAlertsReceived) }
            allowedWarningAlerts -= 1
            if description != .userCanceled { throw fatal(.decodeError, .alertReceived(description)) }
            return
        }
        throw .alertReceived(description)
    }

    /// Refuses to change keys while part of a handshake message is buffered.
    mutating func checkAlignedHandshake() throws(TLSError) {
        if !joiner.isAligned { throw fatal(.unexpectedMessage, .peerMisbehaved(.keyEpochWithPendingFragment)) }
    }

    // MARK: - Handshake

    mutating func handleHandshake(_ message: [UInt8]) throws(TLSError) {
        let payload: HandshakePayload
        do {
            payload = try readHandshakeMessage(message[...])
        } catch {
            throw fatal(error.alert, .invalidMessage(error))
        }
        do {
            try dispatch(payload, message)
        } catch .inappropriateHandshakeMessage(let expected, let got) {
            throw fatal(.unexpectedMessage, .inappropriateHandshakeMessage(expected: expected, got: got))
        }
    }

    mutating func dispatch(_ payload: HandshakePayload, _ message: [UInt8]) throws(TLSError) {
        switch (state, payload) {
        case (.expectServerHelloOrHelloRetryRequest, .serverHello(let sh)), (.expectServerHello, .serverHello(let sh)):
            try handleServerHello(sh, message)
        case (.expectServerHelloOrHelloRetryRequest, .helloRetryRequest(let hrr)):
            try handleHelloRetryRequest(hrr, message)
        case (.expectServerHelloOrHelloRetryRequest, _):
            throw .inappropriateHandshakeMessage(expected: [.serverHello, .helloRetryRequest], got: payload.type)
        case (.expectServerHello, _):
            throw .inappropriateHandshakeMessage(expected: [.serverHello], got: payload.type)
        case (.expectEncryptedExtensions, .encryptedExtensions(let ee)):
            transcript.add(message)
            try handleEncryptedExtensions(ee)
        case (.expectEncryptedExtensions, _):
            throw .inappropriateHandshakeMessage(expected: [.encryptedExtensions], got: payload.type)
        case (.expectCertificateOrCertificateRequest, .certificate(let c)):
            transcript.add(message)
            try handleCertificate(c, clientAuthContext: nil)
        case (.expectCertificateOrCertificateRequest, .certificateRequest(let cr)):
            transcript.add(message)
            try handleCertificateRequest(cr)
        case (.expectCertificateOrCertificateRequest, _):
            throw .inappropriateHandshakeMessage(expected: [.certificate, .certificateRequest], got: payload.type)
        case (.expectCertificate(let context), .certificate(let c)):
            transcript.add(message)
            try handleCertificate(c, clientAuthContext: context)
        case (.expectCertificate, _):
            throw .inappropriateHandshakeMessage(expected: [.certificate], got: payload.type)
        case (.expectCertificateVerify(let chain, let ocsp, let context), .certificateVerify(let cv)):
            try handleCertificateVerify(cv, chain: chain, ocsp: ocsp, clientAuthContext: context)
            transcript.add(message)
        case (.expectCertificateVerify, _):
            throw .inappropriateHandshakeMessage(expected: [.certificateVerify], got: payload.type)
        case (.expectFinished(let context), .finished(let verifyData)):
            try handleFinished(verifyData, message, clientAuthContext: context)
        case (.expectFinished, _):
            throw .inappropriateHandshakeMessage(expected: [.finished], got: payload.type)
        case (.traffic, .newSessionTicket):
            // Resumption isn't supported; tickets are parsed and dropped.
            break
        case (.traffic, .keyUpdate(let request)):
            try handleKeyUpdate(request)
        case (.traffic, _):
            throw .inappropriateHandshakeMessage(expected: [.newSessionTicket, .keyUpdate], got: payload.type)
        case (.failed(let error), _):
            throw error
        }
    }

    mutating func handleHelloRetryRequest(_ hrr: HelloRetryRequest, _ message: [UInt8]) throws(TLSError) {
        try checkAlignedHandshake()
        if hrr.cookie == nil, let group = hrr.keyShare, group == keyShare.group {
            throw fatal(.illegalParameter, .peerMisbehaved(.illegalHelloRetryRequestWithOfferedGroup))
        }
        if let cookie = hrr.cookie, cookie.isEmpty {
            throw fatal(.illegalParameter, .peerMisbehaved(.illegalHelloRetryRequestWithEmptyCookie))
        }
        if hrr.cookie == nil && hrr.keyShare == nil {
            throw fatal(.illegalParameter, .peerMisbehaved(.illegalHelloRetryRequestWithNoChanges))
        }
        if hrr.sessionID != hello.sessionID {
            throw fatal(.illegalParameter, .peerMisbehaved(.illegalHelloRetryRequestWithWrongSessionID))
        }
        guard hrr.supportedVersions == .tlsV1_3 else {
            throw fatal(.illegalParameter, .peerMisbehaved(.illegalHelloRetryRequestWithUnsupportedVersion))
        }
        guard let suite = config.cipherSuites.first(where: { $0.suite == hrr.cipherSuite }) else {
            throw fatal(.illegalParameter, .peerMisbehaved(.illegalHelloRetryRequestWithUnofferedCipherSuite))
        }
        if hrr.hasEncryptedClientHello {
            throw fatal(.unsupportedExtension, .peerMisbehaved(.unsolicitedEncryptedExtension))
        }
        negotiatedCipherSuite = suite
        handshakeKind = .fullWithHelloRetryRequest
        transcript.rollupForHelloRetryRequest(suite.hash)
        transcript.add(message)

        if let group = hrr.keyShare {
            guard let kx = config.keyExchangeGroups.first(where: { $0.name == group }) else {
                throw fatal(.illegalParameter, .peerMisbehaved(.illegalHelloRetryRequestWithUnofferedNamedGroup))
            }
            keyShare = kx.start()
            hello.keyShares = [KeyShareEntry(group: keyShare.group, payload: keyShare.publicKey)]
        }
        if let cookie = hrr.cookie {
            hello.cookie = cookie
            sentExtensions.insert(.cookie)
        }
        emitFakeCCS()
        if let retry = testRetry {
            keyShare = retry.keyShare
            sentExtensions.formUnion(Self.parseRawClientHello(retry.hello).types)
            transcript.add(retry.hello)
            sendPlain(.handshake, retry.hello[...], version: .tlsV1_2)
        } else {
            sendClientHello(recordVersion: .tlsV1_2)
        }
        state = .expectServerHello
    }

    mutating func handleServerHello(_ sh: ServerHello, _ message: [UInt8]) throws(TLSError) {
        let version = sh.legacyVersion == .tlsV1_2 ? (sh.extensions.selectedVersion ?? sh.legacyVersion) : sh.legacyVersion
        guard version == .tlsV1_3 else {
            throw fatal(.protocolVersion, .peerIncompatible(.serverDoesNotSupportTLS13))
        }
        if sh.compressionMethod != 0 {
            throw fatal(.illegalParameter, .peerMisbehaved(.selectedUnofferedCompression))
        }
        let allowedUnsolicited: Set<ExtensionType> = [.renegotiationInfo]
        if sh.extensions.allTypes.contains(where: { !sentExtensions.contains($0) && !allowedUnsolicited.contains($0) }) {
            throw fatal(.unsupportedExtension, .peerMisbehaved(.unsolicitedServerHelloExtension))
        }
        guard let suite = config.cipherSuites.first(where: { $0.suite == sh.cipherSuite }) else {
            throw fatal(.handshakeFailure, .peerMisbehaved(.selectedUnofferedCipherSuite))
        }
        if let previous = negotiatedCipherSuite, previous != suite {
            throw fatal(.illegalParameter, .peerMisbehaved(.selectedDifferentCipherSuiteAfterRetry))
        }
        negotiatedCipherSuite = suite
        transcript.add(message)

        // tls13::validate_server_hello
        let allowedPlaintext: Set<ExtensionType> = [.keyShare, .preSharedKey, .supportedVersions]
        if sh.extensions.knownTypes.contains(where: { !allowedPlaintext.contains($0) }) {
            throw fatal(.unsupportedExtension, .peerMisbehaved(.unexpectedCleartextExtension))
        }
        // RFC 8446 § 4.1.3: the session ID must echo ours.
        if sh.sessionID != hello.sessionID {
            throw fatal(.illegalParameter, .peerMisbehaved(.serverEchoedCompatibilitySessionID))
        }
        guard let theirShare = sh.extensions.keyShare else {
            throw fatal(.missingExtension, .peerMisbehaved(.missingKeyShare))
        }
        guard theirShare.group == keyShare.group else {
            throw fatal(.illegalParameter, .peerMisbehaved(.wrongGroupForKeyShare))
        }
        if sh.extensions.presharedKey != nil {
            throw .peerMisbehaved(.selectedUnofferedPSK)
        }
        let shared: [UInt8]
        do {
            shared = try keyShare.complete(theirShare.payload)
        } catch {
            throw fatal(.illegalParameter, error)
        }
        negotiatedKeyExchangeGroup = theirShare.group
        if handshakeKind == nil { handshakeKind = .full }

        var ks = KeySchedule(hash: suite.hash)
        ks.inputSecret(shared)
        try checkAlignedHandshake()
        let h = transcript.currentHash(suite.hash)
        clientHandshakeSecret = ks.clientHandshakeTrafficSecret(h)
        serverHandshakeSecret = ks.serverHandshakeTrafficSecret(h)
        keySchedule = ks
        decrypter = RecordProtection(suite: suite, secret: serverHandshakeSecret)
        encrypter = RecordProtection(suite: suite, secret: clientHandshakeSecret)
        emitFakeCCS()
        state = .expectEncryptedExtensions
    }

    mutating func handleEncryptedExtensions(_ ee: ServerExtensions) throws(TLSError) {
        if ee.allTypes.contains(where: { !sentExtensions.contains($0) }) {
            throw fatal(.unsupportedExtension, .peerMisbehaved(.unsolicitedEncryptedExtension))
        }
        let disallowed: Set<ExtensionType> = [
            .keyShare, .preSharedKey, .supportedVersions,
            .ecPointFormats, .sessionTicket, .renegotiationInfo, .extendedMasterSecret,
        ]
        if ee.knownTypes.contains(where: { disallowed.contains($0) }) {
            throw fatal(.unsupportedExtension, .peerMisbehaved(.disallowedEncryptedExtension))
        }
        alpnProtocol = ee.selectedProtocol
        if let p = alpnProtocol, config.checkSelectedALPN, !config.alpnProtocols.contains(p) {
            throw fatal(.illegalParameter, .peerMisbehaved(.selectedUnofferedApplicationProtocol))
        }
        if ee.earlyDataAck {
            throw .peerMisbehaved(.unsolicitedEncryptedExtension)
        }
        state = .expectCertificateOrCertificateRequest
    }

    mutating func handleCertificateRequest(_ cr: CertificateRequestTLS13) throws(TLSError) {
        if !cr.context.isEmpty {
            throw fatal(.decodeError, .invalidMessage(.invalidCertRequest))
        }
        let compatible = (cr.signatureAlgorithms ?? []).filter(\.supportedInTLS13)
        if compatible.isEmpty {
            throw fatal(.handshakeFailure, .peerIncompatible(.noCertificateRequestSignatureSchemesInCommon))
        }
        // No client certificates: an empty Certificate is sent after the
        // server's Finished.
        state = .expectCertificate(clientAuthContext: cr.context)
    }

    mutating func handleCertificate(_ c: CertificatePayloadTLS13, clientAuthContext: [UInt8]?) throws(TLSError) {
        if !c.context.isEmpty {
            throw fatal(.decodeError, .invalidMessage(.invalidCertRequest))
        }
        if c.entries.contains(where: \.hasStatus) {
            throw fatal(.unsupportedExtension, .peerMisbehaved(.unsolicitedCertExtension))
        }
        state = .expectCertificateVerify(
            chain: c.entries.map(\.certificate), ocsp: [], clientAuthContext: clientAuthContext)
    }

    /// The crate's `send_cert_verify_error_alert`.
    mutating func certVerifyFailure(_ error: TLSError) -> TLSError {
        switch error {
        case .invalidCertificate(let e): return fatal(e.alert, error)
        case .peerMisbehaved: return fatal(.illegalParameter, error)
        default: return fatal(.handshakeFailure, error)
        }
    }

    mutating func handleCertificateVerify(
        _ cv: DigitallySigned, chain: [[UInt8]], ocsp: [UInt8], clientAuthContext: [UInt8]?
    ) throws(TLSError) {
        guard let endEntity = chain.first else { throw .noCertificatesPresented }
        let intermediates = Array(chain.dropFirst())
        do {
            try config.verifier.verifyServerCertificate(
                endEntity: endEntity, intermediates: intermediates, serverName: serverName,
                ocspResponse: ocsp, now: config.currentTime())
        } catch {
            throw certVerifyFailure(error)
        }
        let h = transcript.currentHash(negotiatedCipherSuite!.hash)
        if !config.verifier.supportedSchemes.contains(cv.scheme) {
            throw certVerifyFailure(.peerMisbehaved(.signedHandshakeWithUnadvertisedSigScheme))
        }
        do {
            try config.verifier.verifyTLS13Signature(
                message: constructServerVerifyMessage(h), certificate: endEntity, signature: cv)
        } catch {
            throw certVerifyFailure(error)
        }
        peerCertificates = chain
        state = .expectFinished(clientAuthContext: clientAuthContext)
    }

    mutating func handleFinished(_ verifyData: [UInt8], _ message: [UInt8], clientAuthContext: [UInt8]?) throws(TLSError) {
        let suite = negotiatedCipherSuite!
        var ks = keySchedule!
        let expected = ks.signFinished(baseKey: serverHandshakeSecret, transcriptHash: transcript.currentHash(suite.hash))
        guard constantTimeEqual(expected, verifyData) else {
            throw fatal(.decryptError, .decryptError)
        }
        transcript.add(message)
        let hashAfterHandshake = transcript.currentHash(suite.hash)

        // Client authentication: always an empty Certificate.
        if let context = clientAuthContext {
            let certificate = handshakeMessage(.certificate, CertificatePayloadTLS13(context: context, entries: []).encode())
            transcript.add(certificate)
            try sendEncrypted(.handshake, certificate[...])
        }

        ks.inputEmpty()
        clientTrafficSecret = ks.clientApplicationTrafficSecret(hashAfterHandshake)
        serverTrafficSecret = ks.serverApplicationTrafficSecret(hashAfterHandshake)
        exporterSecret = ks.exporterMasterSecret(hashAfterHandshake)
        decrypter = RecordProtection(suite: suite, secret: serverTrafficSecret)

        let verify = ks.signFinished(baseKey: clientHandshakeSecret, transcriptHash: transcript.currentHash(suite.hash))
        let finished = handshakeMessage(.finished, verify)
        transcript.add(finished)
        try sendEncrypted(.handshake, finished[...])

        try checkAlignedHandshake()
        encrypter = RecordProtection(suite: suite, secret: clientTrafficSecret)
        keySchedule = ks
        state = .traffic
        transcript = Transcript()

        if !pendingPlaintext.isEmpty {
            let data = pendingPlaintext
            pendingPlaintext = []
            try sendEncrypted(.applicationData, data[...])
        }
    }

    mutating func handleKeyUpdate(_ request: UInt8) throws(TLSError) {
        try checkAlignedHandshake()
        if allowedKeyUpdateRequests == 0 { throw .peerMisbehaved(.tooManyKeyUpdateRequests) }
        allowedKeyUpdateRequests -= 1
        switch request {
        case 0: break
        case 1:
            try sendEncrypted(.handshake, handshakeMessage(.keyUpdate, [0])[...])
            updateEncrypter()
        default:
            throw fatal(.illegalParameter, .invalidMessage(.invalidKeyUpdate))
        }
        serverTrafficSecret = keySchedule!.nextTrafficSecret(serverTrafficSecret)
        decrypter = RecordProtection(suite: negotiatedCipherSuite!, secret: serverTrafficSecret)
    }

    mutating func updateEncrypter() {
        clientTrafficSecret = keySchedule!.nextTrafficSecret(clientTrafficSecret)
        encrypter = RecordProtection(suite: negotiatedCipherSuite!, secret: clientTrafficSecret)
    }
}

/// Compares two byte strings in time that depends only on their lengths.
func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count { diff |= a[i] ^ b[i] }
    return diff == 0
}
