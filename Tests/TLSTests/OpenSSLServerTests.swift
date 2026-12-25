// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Testing
import TLS
import WebPKI

/// Handshakes against `openssl s_server` (RFC-0060 D4): each cipher suite,
/// key exchange group and signature scheme, plus refusals.
@Suite(.serialized, .enabled(if: opensslAvailable, "needs openssl 3"))
struct OpenSSLServerTests {
    func config() -> ClientConfig {
        ClientConfig(trustAnchors: [fixtureAnchor])
    }

    func connect(
        _ server: OpenSSLServer, _ config: ClientConfig, name: String = "localhost"
    ) throws -> (ClientConnection, TCPSocket) {
        let socket = try TCPSocket(port: server.port)
        var tls = try ClientConnection(config: config, serverName: try ServerName(name))
        try handshake(&tls, socket)
        return (tls, socket)
    }

    @Test(arguments: SupportedCipherSuite.all)
    func cipherSuite(_ suite: SupportedCipherSuite) throws {
        let server = try OpenSSLServer(cert: "ecdsa-p256", ["-ciphersuites", openSSLName(suite)])
        var c = config()
        c.cipherSuites = [suite]
        var (tls, socket) = try connect(server, c)
        defer { socket.closeSocket() }
        #expect(tls.negotiatedCipherSuite == suite)
        let page = try fetch(&tls, socket)
        #expect(page.contains("HTTP/1.0 200 ok"))
        #expect(page.contains(openSSLName(suite)))
    }

    @Test(arguments: [("X25519", NamedGroup.x25519), ("P-256", .secp256r1), ("P-384", .secp384r1)])
    func keyExchangeGroup(_ openssl: String, _ group: NamedGroup) throws {
        let server = try OpenSSLServer(cert: "ecdsa-p256", ["-groups", openssl])
        var c = config()
        c.keyExchangeGroups = SupportedKeyExchangeGroup.all.filter { $0.name == group }
        var (tls, socket) = try connect(server, c)
        defer { socket.closeSocket() }
        #expect(tls.negotiatedKeyExchangeGroup == group)
        #expect(tls.handshakeKind == .full)
        #expect(try fetch(&tls, socket).contains("200 ok"))
    }

    @Test func helloRetryRequestForAnotherGroup() throws {
        // We send an X25519 share; the server only does P-256.
        let server = try OpenSSLServer(cert: "ecdsa-p256", ["-groups", "P-256"])
        var (tls, socket) = try connect(server, config())
        defer { socket.closeSocket() }
        #expect(tls.handshakeKind == .fullWithHelloRetryRequest)
        #expect(tls.negotiatedKeyExchangeGroup == .secp256r1)
        #expect(try fetch(&tls, socket).contains("200 ok"))
    }

    @Test(arguments: [
        ("ecdsa-p256", SignatureScheme.ECDSA_NISTP256_SHA256),
        ("ecdsa-p384", .ECDSA_NISTP384_SHA384),
        ("rsa2048", .RSA_PSS_SHA256),
        ("ed25519", .ED25519),
    ])
    func signatureScheme(_ cert: String, _ scheme: SignatureScheme) throws {
        let server = try OpenSSLServer(cert: cert, ["-sigalgs", openSSLName(scheme)])
        var (tls, socket) = try connect(server, config())
        defer { socket.closeSocket() }
        #expect(tls.peerCertificates?.count == 1)
        #expect(try fetch(&tls, socket).contains("200 ok"))
    }

    @Test func alpn() throws {
        let server = try OpenSSLServer(cert: "ecdsa-p256", ["-alpn", "http/1.1"])
        var c = config()
        c.alpnProtocols = [Array("h2".utf8), Array("http/1.1".utf8)]
        var (tls, socket) = try connect(server, c)
        defer { socket.closeSocket() }
        #expect(tls.alpnProtocol == Array("http/1.1".utf8))
        #expect(try fetch(&tls, socket).contains("200 ok"))
    }

    @Test func ipAddressName() throws {
        let server = try OpenSSLServer(cert: "ecdsa-p256")
        var (tls, socket) = try connect(server, config(), name: "127.0.0.1")
        defer { socket.closeSocket() }
        #expect(try fetch(&tls, socket).contains("200 ok"))
    }

    @Test func certificateRequestGetsEmptyCertificate() throws {
        // -verify asks for a client certificate but doesn't require one.
        let server = try OpenSSLServer(cert: "ecdsa-p256", ["-verify", "1"])
        var (tls, socket) = try connect(server, config())
        defer { socket.closeSocket() }
        #expect(try fetch(&tls, socket).contains("200 ok"))
    }

    @Test func dataSentDuringHandshakeIsDelivered() throws {
        let server = try OpenSSLServer(cert: "ecdsa-p256")
        let socket = try TCPSocket(port: server.port)
        defer { socket.closeSocket() }
        var tls = try ClientConnection(config: config(), serverName: try ServerName("localhost"))
        try tls.send(Array("GET / HTTP/1.0\r\n\r\n".utf8))
        try handshake(&tls, socket)
        var response: [UInt8] = []
        while !tls.hasReceivedCloseNotify {
            let input = try socket.receive()
            if input.isEmpty { break }
            tls.feed(input)
            response += try tls.read()
        }
        #expect(String(decoding: response, as: UTF8.self).contains("200 ok"))
    }

    @Test func keyUpdateRequest() throws {
        let server = try OpenSSLServer(cert: "ecdsa-p256")
        var (tls, socket) = try connect(server, config())
        defer { socket.closeSocket() }
        try tls.requestKeyUpdate()
        #expect(try fetch(&tls, socket).contains("200 ok"))
    }

    @Test func largeResponseAcrossManyRecords() throws {
        // -WWW serves files relative to the working directory; the CA
        // certificate's PEM is small, so ask for the status page with a
        // long path instead, which -www echoes back.
        let server = try OpenSSLServer(cert: "rsa2048")
        var (tls, socket) = try connect(server, config())
        defer { socket.closeSocket() }
        let page = try fetch(&tls, socket, path: "/" + String(repeating: "a", count: 40_000))
        #expect(page.contains("200 ok"))
    }

    @Test func wrongHostIsRefused() throws {
        let server = try OpenSSLServer(cert: "ecdsa-p256")
        #expect {
            _ = try connect(server, config(), name: "example.com")
        } throws: { error in
            guard case TLSError.invalidCertificate(.webPKI(.certNotValidForName)) = error else { return false }
            return true
        }
    }

    @Test func expiredCertificateIsRefused() throws {
        let server = try OpenSSLServer(cert: "expired")
        #expect {
            _ = try connect(server, config())
        } throws: { error in
            guard case TLSError.invalidCertificate(.webPKI(.certExpired)) = error else { return false }
            return true
        }
    }

    @Test func untrustedIssuerIsRefused() throws {
        let server = try OpenSSLServer(cert: "untrusted")
        #expect(throws: TLSError.invalidCertificate(.webPKI(.unknownIssuer))) {
            _ = try connect(server, config())
        }
    }

    @Test func tls12OnlyServerIsRefused() throws {
        let server = try OpenSSLServer(cert: "ecdsa-p256", version: "-tls1_2")
        // We offer no TLS 1.2 cipher suites, so the server refuses with an
        // alert before choosing a version.
        #expect(throws: TLSError.alertReceived(.protocolVersion)) {
            _ = try connect(server, config())
        }
    }
}

func openSSLName(_ suite: SupportedCipherSuite) -> String {
    switch suite.suite {
    case .TLS13_AES_128_GCM_SHA256: return "TLS_AES_128_GCM_SHA256"
    case .TLS13_AES_256_GCM_SHA384: return "TLS_AES_256_GCM_SHA384"
    default: return "TLS_CHACHA20_POLY1305_SHA256"
    }
}

func openSSLName(_ scheme: SignatureScheme) -> String {
    switch scheme {
    case .ECDSA_NISTP256_SHA256: return "ecdsa_secp256r1_sha256"
    case .ECDSA_NISTP384_SHA384: return "ecdsa_secp384r1_sha384"
    case .RSA_PSS_SHA256: return "rsa_pss_rsae_sha256"
    default: return "ed25519"
    }
}
