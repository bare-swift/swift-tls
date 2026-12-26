// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Crypto
import Testing
import WebPKI

@testable import TLS

/// A scripted, in-memory TLS 1.3 server for driving `ClientConnection`
/// through good and bad handshakes. It plays the part of the crate's
/// in-process server in rustls's `client/test.rs` and `tests/api.rs`, with
/// hooks to change or replace any message it sends.
struct TestServer {
    struct Options {
        var cipherSuite = SupportedCipherSuite.TLS13_AES_128_GCM_SHA256
        /// The group to send a HelloRetryRequest for, if any.
        var helloRetryGroup: NamedGroup?
        var helloRetryCookie: [UInt8]?
        var echoSessionID = true
        var alpn: [UInt8]?
        var acknowledgeSNI = false
        var certificateRequest = false
        var chain: [[UInt8]] = [readFile(fixturesDirectory + "/openssl/ecdsa-p256.der")]
        var signatureScheme = SignatureScheme.ECDSA_NISTP256_SHA256
        /// Extra extensions, as (type, body), added to these messages.
        var serverHelloExtensions: [(UInt16, [UInt8])] = []
        var helloRetryExtensions: [(UInt16, [UInt8])] = []
        var encryptedExtensions: [(UInt16, [UInt8])] = []
        var certificateEntryExtensions: [(UInt16, [UInt8])] = []
        /// Called with each handshake message (type byte, length and body)
        /// before it is sent and added to the transcript; may change it.
        var mutate: (@Sendable (inout [UInt8]) -> Void)?
        /// Messages to send, encrypted, after EncryptedExtensions.
        var extraHandshakeAfterEncryptedExtensions: [[UInt8]] = []
        var corruptSignature = false
        var corruptFinished = false
    }

    var options: Options
    var transcript = Transcript()
    var keySchedule: KeySchedule?
    var sentHelloRetry = false
    var clientHandshakeSecret: [UInt8] = []
    var serverHandshakeSecret: [UInt8] = []
    var clientApplicationSecret: [UInt8] = []
    var serverApplicationSecret: [UInt8] = []
    var encrypter: RecordProtection?
    var decrypter: RecordProtection?
    var expectedClientFinished: [UInt8] = []
    var sessionID: [UInt8] = []
    var clientHello = ParsedClientHello()
    var clientFinished = false
    var joiner = HandshakeJoiner()

    /// What the client sent after its Finished, in order.
    var received: [(ContentType, [UInt8])] = []
    var clientCertificate: [UInt8]?

    init(_ options: Options = Options()) {
        self.options = options
    }

    var hash: HashAlgorithm { options.cipherSuite.hash }

    // MARK: - Reading the client

    struct ParsedClientHello {
        var random: [UInt8] = []
        var sessionID: [UInt8] = []
        var cipherSuites: [UInt16] = []
        var extensionTypes: [UInt16] = []
        var keyShares: [(NamedGroup, [UInt8])] = []
        var supportedGroups: [UInt16] = []
        var signatureSchemes: [UInt16] = []
        var alpn: [[UInt8]] = []
        var serverName: [UInt8]?
        var cookie: [UInt8]?
        var raw: [UInt8] = []
    }

    static func parseClientHello(_ message: [UInt8]) throws -> ParsedClientHello {
        var out = ParsedClientHello()
        out.raw = message
        var r = Reader(message)
        _ = try r.u8()
        _ = try r.u24()
        _ = try r.u16()
        out.random = try r.random()
        out.sessionID = try r.sessionID()
        var suites = try r.lengthPrefixed(.u16)
        while suites.anyLeft { out.cipherSuites.append(try suites.u16()) }
        _ = try r.payload(.u8)
        var exts = try r.lengthPrefixed(.u16)
        while exts.anyLeft {
            let type = try exts.u16()
            var body = try exts.lengthPrefixed(.u16)
            out.extensionTypes.append(type)
            switch ExtensionType(rawValue: type) {
            case .keyShare:
                var list = try body.lengthPrefixed(.u16)
                while list.anyLeft {
                    out.keyShares.append((NamedGroup(rawValue: try list.u16()), try list.payload(.u16)))
                }
            case .ellipticCurves:
                var list = try body.lengthPrefixed(.u16)
                while list.anyLeft { out.supportedGroups.append(try list.u16()) }
            case .signatureAlgorithms:
                var list = try body.lengthPrefixed(.u16)
                while list.anyLeft { out.signatureSchemes.append(try list.u16()) }
            case .applicationLayerProtocolNegotiation:
                var list = try body.lengthPrefixed(.u16)
                while list.anyLeft { out.alpn.append(try list.payload(.u8)) }
            case .serverName:
                var list = try body.lengthPrefixed(.u16)
                _ = try list.u8()
                out.serverName = try list.payload(.u16)
            case .cookie:
                out.cookie = try body.payload(.u16)
            default:
                break
            }
        }
        return out
    }

    /// Splits `bytes` into records.
    static func records(_ bytes: [UInt8]) throws -> [(ContentType, ArraySlice<UInt8>)] {
        var out: [(ContentType, ArraySlice<UInt8>)] = []
        var rest = bytes[...]
        while let (record, used) = try readRecord(rest) {
            out.append((record.type, record.payload))
            rest = rest.dropFirst(used)
        }
        return out
    }

    // MARK: - The server's flight

    /// Answers the client's first flight (or its second, after a
    /// HelloRetryRequest) with the server's records.
    mutating func respond(to clientBytes: [UInt8]) throws -> [UInt8] {
        var hello: [UInt8]?
        for (type, payload) in try Self.records(clientBytes) where type == .handshake {
            joiner.add(payload)
            hello = try joiner.next()
        }
        let message = try #require(hello)
        clientHello = try Self.parseClientHello(message)
        sessionID = options.echoSessionID ? clientHello.sessionID : [UInt8](repeating: 0xee, count: 32)

        if let group = options.helloRetryGroup, !sentHelloRetry {
            sentHelloRetry = true
            transcript.add(message)
            transcript.rollupForHelloRetryRequest(hash)
            var exts: [(UInt16, [UInt8])] = [
                (ExtensionType.supportedVersions.rawValue, [0x03, 0x04]),
                (ExtensionType.keyShare.rawValue, u16(group.rawValue)),
            ]
            if let cookie = options.helloRetryCookie {
                exts.append((ExtensionType.cookie.rawValue, u16(UInt16(cookie.count)) + cookie))
            }
            exts += options.helloRetryExtensions
            let hrr = serverHello(random: helloRetryRequestRandom, extensions: exts)
            return plaintextHandshake(hrr)
        }

        transcript.add(message)
        let (group, share) = try #require(clientHello.keyShares.first)
        let kx = try #require(SupportedKeyExchangeGroup.all.first { $0.name == group }).start()
        let shared = try kx.complete(share)
        var random = [UInt8](repeating: 0, count: 32)
        for i in random.indices { random[i] = UInt8.random(in: 0...255) }
        let exts: [(UInt16, [UInt8])] =
            [
                (ExtensionType.supportedVersions.rawValue, [0x03, 0x04]),
                (ExtensionType.keyShare.rawValue, u16(group.rawValue) + u16(UInt16(kx.publicKey.count)) + kx.publicKey),
            ] + options.serverHelloExtensions
        var out = plaintextHandshake(serverHello(random: random, extensions: exts))

        var ks = KeySchedule(hash: hash)
        ks.inputSecret(shared)
        let h = transcript.currentHash(hash)
        clientHandshakeSecret = ks.clientHandshakeTrafficSecret(h)
        serverHandshakeSecret = ks.serverHandshakeTrafficSecret(h)
        encrypter = RecordProtection(suite: options.cipherSuite, secret: serverHandshakeSecret)
        decrypter = RecordProtection(suite: options.cipherSuite, secret: clientHandshakeSecret)

        var ee = options.encryptedExtensions
        if let alpn = options.alpn {
            ee.append((ExtensionType.applicationLayerProtocolNegotiation.rawValue, u16(UInt16(alpn.count + 1)) + [UInt8(alpn.count)] + alpn))
        }
        if options.acknowledgeSNI { ee.append((ExtensionType.serverName.rawValue, [])) }
        out += try encryptedHandshake(handshakeMessage(.encryptedExtensions, extensionBlock(ee)))
        for extra in options.extraHandshakeAfterEncryptedExtensions {
            out += try encryptedHandshake(extra)
        }

        if options.certificateRequest {
            // context, then signature_algorithms.
            let schemes: [UInt8] = [0x04, 0x03, 0x08, 0x04]
            let ext = u16(ExtensionType.signatureAlgorithms.rawValue) + u16(UInt16(schemes.count + 2)) + u16(UInt16(schemes.count)) + schemes
            out += try encryptedHandshake(handshakeMessage(.certificateRequest, [0] + u16(UInt16(ext.count)) + ext))
        }

        var entries: [UInt8] = []
        for (i, der) in options.chain.enumerated() {
            entries += u24(der.count) + der
            entries += i == 0 ? extensionBlock(options.certificateEntryExtensions) : [0, 0]
        }
        out += try encryptedHandshake(handshakeMessage(.certificate, [0] + u24(entries.count) + entries))

        let toSign = constructServerVerifyMessage(transcript.currentHash(hash))
        var signature = try sign(toSign)
        if options.corruptSignature { signature[signature.count / 2] ^= 1 }
        out += try encryptedHandshake(
            handshakeMessage(.certificateVerify, u16(options.signatureScheme.rawValue) + u16(UInt16(signature.count)) + signature))

        var verifyData = ks.signFinished(baseKey: serverHandshakeSecret, transcriptHash: transcript.currentHash(hash))
        if options.corruptFinished { verifyData[0] ^= 1 }
        out += try encryptedHandshake(handshakeMessage(.finished, verifyData))

        let afterServerFinished = transcript.currentHash(hash)
        ks.inputEmpty()
        clientApplicationSecret = ks.clientApplicationTrafficSecret(afterServerFinished)
        serverApplicationSecret = ks.serverApplicationTrafficSecret(afterServerFinished)
        keySchedule = ks
        encrypter = RecordProtection(suite: options.cipherSuite, secret: serverApplicationSecret)
        return out
    }

    func sign(_ message: [UInt8]) throws -> [UInt8] {
        let pem = String(decoding: readFile(fixturesDirectory + "/openssl/ecdsa-p256.key"), as: UTF8.self)
        switch options.signatureScheme {
        case .ECDSA_NISTP256_SHA256:
            let key = try P256.Signing.PrivateKey(pemRepresentation: pem)
            return Array(try key.signature(for: message).derRepresentation)
        default:
            // A scheme this key can't make: send junk and let the client
            // reject the scheme or the signature.
            return [UInt8](repeating: 0x30, count: 70)
        }
    }

    // MARK: - After the handshake

    /// Reads the client's records after the server's flight: its Finished,
    /// then anything else, which lands in `received`.
    mutating func receive(_ clientBytes: [UInt8]) throws {
        for (type, payload) in try Self.records(clientBytes) {
            if type == .changeCipherSpec { continue }
            guard var d = decrypter else { throw TLSError.general("plaintext record after hello") }
            let (inner, plain) = try d.open(payload)
            decrypter = d
            if !clientFinished && inner == .handshake {
                joiner.add(plain)
                while let message = try joiner.next() {
                    if HandshakeType(rawValue: message[0]) == .certificate {
                        clientCertificate = message
                        transcript.add(message)
                        continue
                    }
                    guard HandshakeType(rawValue: message[0]) == .finished else {
                        throw TLSError.general("unexpected client message \(message[0])")
                    }
                    let expected = try #require(keySchedule).signFinished(
                        baseKey: clientHandshakeSecret, transcriptHash: transcript.currentHash(hash))
                    guard Array(message[4...]) == expected else { throw TLSError.decryptError }
                    clientFinished = true
                    decrypter = RecordProtection(suite: options.cipherSuite, secret: clientApplicationSecret)
                }
                continue
            }
            received.append((inner, plain))
            if inner == .handshake, plain.first == HandshakeType.keyUpdate.rawValue {
                clientApplicationSecret = try #require(keySchedule).nextTrafficSecret(clientApplicationSecret)
                decrypter = RecordProtection(suite: options.cipherSuite, secret: clientApplicationSecret)
            }
        }
    }

    /// One encrypted record carrying `bytes` as `type`, under the current
    /// server keys.
    mutating func encrypted(_ type: ContentType, _ bytes: [UInt8]) throws -> [UInt8] {
        var e = try #require(encrypter)
        let record = try e.seal(type: type, bytes[...])
        encrypter = e
        return record
    }

    /// A KeyUpdate from the server; switches the server's write keys.
    mutating func keyUpdate(requestPeer: Bool) throws -> [UInt8] {
        let record = try encrypted(.handshake, handshakeMessage(.keyUpdate, [requestPeer ? 1 : 0]))
        serverApplicationSecret = try #require(keySchedule).nextTrafficSecret(serverApplicationSecret)
        encrypter = RecordProtection(suite: options.cipherSuite, secret: serverApplicationSecret)
        return record
    }

    /// The application data the client sent after its Finished.
    var receivedApplicationData: [UInt8] {
        received.filter { $0.0 == .applicationData }.flatMap(\.1)
    }

    // MARK: - Building messages

    func serverHello(random: [UInt8], extensions: [(UInt16, [UInt8])]) -> [UInt8] {
        var body: [UInt8] = [0x03, 0x03] + random
        body += [UInt8(sessionID.count)] + sessionID
        body += u16(options.cipherSuite.suite.rawValue)
        body += [0]
        body += extensionBlock(extensions)
        return handshakeMessage(.serverHello, body)
    }

    mutating func plaintextHandshake(_ message: [UInt8]) -> [UInt8] {
        var m = message
        options.mutate?(&m)
        transcript.add(m)
        return [ContentType.handshake.rawValue, 0x03, 0x03] + u16(UInt16(m.count)) + m
    }

    mutating func encryptedHandshake(_ message: [UInt8]) throws -> [UInt8] {
        var m = message
        options.mutate?(&m)
        transcript.add(m)
        return try encrypted(.handshake, m)
    }
}

func u16(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xff)] }
func u24(_ v: Int) -> [UInt8] { [UInt8(v >> 16 & 0xff), UInt8(v >> 8 & 0xff), UInt8(v & 0xff)] }

func extensionBlock(_ exts: [(UInt16, [UInt8])]) -> [UInt8] {
    var body: [UInt8] = []
    for (type, data) in exts { body += u16(type) + u16(UInt16(data.count)) + data }
    return u16(UInt16(body.count)) + body
}

/// The client wants more bytes than the server sent.
struct Stalled: Error {}

/// A client and server that have completed a handshake in memory.
struct ConnectedPair {
    var client: ClientConnection
    var server: TestServer

    static func make(
        _ options: TestServer.Options = TestServer.Options(), config: ClientConfig = testClientConfig()
    ) throws -> ConnectedPair {
        var client = try ClientConnection(config: config, serverName: try ServerName("localhost"))
        var server = TestServer(options)
        let flight = try server.respond(to: client.drain())
        client.feed(flight)
        try client.process()
        if !client.isHandshaking {
            try server.receive(client.drain())
        } else {
            // A HelloRetryRequest: one more round trip. With nothing to
            // send, the client is waiting for bytes that will never come.
            let retry = client.drain()
            if try !TestServer.records(retry).contains(where: { $0.0 == .handshake }) { throw Stalled() }
            let second = try server.respond(to: retry)
            client.feed(second)
            try client.process()
            try server.receive(client.drain())
        }
        return ConnectedPair(client: client, server: server)
    }
}

func testClientConfig() -> ClientConfig {
    ClientConfig(trustAnchors: [fixtureAnchor])
}

extension ClientConnection {
    /// Everything the client has queued to send.
    mutating func drain() -> [UInt8] {
        var out: [UInt8] = []
        _ = write(into: &out)
        return out
    }
}
