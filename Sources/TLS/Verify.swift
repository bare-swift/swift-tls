// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import WebPKI
import WebPKICrypto

/// A signature from a handshake message: the scheme and the signature bytes.
/// The crate's `DigitallySignedStruct`.
public struct DigitallySigned: Sendable, Hashable {
    /// The signature scheme the peer used.
    public var scheme: SignatureScheme
    /// The signature.
    public var signature: [UInt8]

    public init(scheme: SignatureScheme, signature: [UInt8]) {
        self.scheme = scheme
        self.signature = signature
    }
}

/// Decides whether to trust the server. The crate's `ServerCertVerifier`.
///
/// The default, ``WebPKIServerVerifier``, checks the chain against trust
/// anchors and the name against the certificate. Replace it only to add
/// checks (pinning, say) or for tests: a verifier that accepts everything
/// makes the connection as insecure as plain text.
public protocol ServerCertificateVerifier: Sendable {
    /// Checks the server's certificate chain and name. `intermediates` is the
    /// rest of the server's Certificate message, in the order sent.
    func verifyServerCertificate(
        endEntity: [UInt8],
        intermediates: [[UInt8]],
        serverName: ServerName,
        ocspResponse: [UInt8],
        now: UnixTime
    ) throws(TLSError)

    /// Checks the CertificateVerify signature over `message`, made with the
    /// key in `certificate`.
    func verifyTLS13Signature(message: [UInt8], certificate: [UInt8], signature: DigitallySigned) throws(TLSError)

    /// The signature schemes offered in the ClientHello, best first.
    var supportedSchemes: [SignatureScheme] { get }
}

/// The default verifier: path building, validity and name checks from
/// swift-webpki, with swift-crypto's algorithms. The crate's
/// `WebPkiServerVerifier`, without revocation lists.
public struct WebPKIServerVerifier: ServerCertificateVerifier {
    /// The CAs the server's chain must end at.
    public var trustAnchors: [TrustAnchor]

    /// Creates a verifier that trusts `trustAnchors`, for example
    /// `WebPKIRoots.tlsServerRoots` from swift-webpki-roots.
    public init(trustAnchors: [TrustAnchor]) {
        self.trustAnchors = trustAnchors
    }

    public func verifyServerCertificate(
        endEntity: [UInt8],
        intermediates: [[UInt8]],
        serverName: ServerName,
        ocspResponse: [UInt8],
        now: UnixTime
    ) throws(TLSError) {
        do {
            let cert = try EndEntityCertificate(der: endEntity)
            _ = try cert.verify(
                supportedAlgorithms: Self.chainAlgorithms,
                trustAnchors: trustAnchors,
                intermediates: intermediates,
                time: now,
                usage: KeyUsage.serverAuth
            )
            // OCSP responses are accepted unvalidated, as rustls does.
            try cert.verifyIsValid(for: serverName)
        } catch {
            throw .invalidCertificate(.webPKI(error))
        }
    }

    public func verifyTLS13Signature(message: [UInt8], certificate: [UInt8], signature: DigitallySigned) throws(TLSError) {
        try verifyTLS13SignatureWithWebPKI(message: message, certificate: certificate, signature: signature)
    }

    public var supportedSchemes: [SignatureScheme] { offeredSignatureSchemes }

    /// The algorithms accepted in certificate chains: rustls's ring provider's
    /// `SUPPORTED_SIG_ALGS.all`.
    static let chainAlgorithms: [any SignatureVerificationAlgorithm] = [
        WebPKICrypto.ecdsaP256SHA256,
        WebPKICrypto.ecdsaP256SHA384,
        WebPKICrypto.ecdsaP384SHA256,
        WebPKICrypto.ecdsaP384SHA384,
        WebPKICrypto.ed25519,
        WebPKICrypto.rsaPSS_2048_8192SHA256LegacyKey,
        WebPKICrypto.rsaPSS_2048_8192SHA384LegacyKey,
        WebPKICrypto.rsaPSS_2048_8192SHA512LegacyKey,
        WebPKICrypto.rsaPKCS1_2048_8192SHA256,
        WebPKICrypto.rsaPKCS1_2048_8192SHA384,
        WebPKICrypto.rsaPKCS1_2048_8192SHA512,
        WebPKICrypto.rsaPKCS1_2048_8192SHA256AbsentParams,
        WebPKICrypto.rsaPKCS1_2048_8192SHA384AbsentParams,
        WebPKICrypto.rsaPKCS1_2048_8192SHA512AbsentParams,
    ]
}

/// The TLS 1.3 signature schemes and the algorithm that checks each: the
/// first entry of each row of the ring provider's `mapping`, minus the
/// RSA PKCS#1 rows, which TLS 1.3 forbids in CertificateVerify.
let tls13SchemeMapping: [(SignatureScheme, any SignatureVerificationAlgorithm)] = [
    (.ECDSA_NISTP384_SHA384, WebPKICrypto.ecdsaP384SHA384),
    (.ECDSA_NISTP256_SHA256, WebPKICrypto.ecdsaP256SHA256),
    (.ED25519, WebPKICrypto.ed25519),
    (.RSA_PSS_SHA512, WebPKICrypto.rsaPSS_2048_8192SHA512LegacyKey),
    (.RSA_PSS_SHA384, WebPKICrypto.rsaPSS_2048_8192SHA384LegacyKey),
    (.RSA_PSS_SHA256, WebPKICrypto.rsaPSS_2048_8192SHA256LegacyKey),
]

/// Signature schemes offered in the ClientHello. rustls offers the RSA PKCS#1
/// schemes too, because RFC 8446 § 4.2.3 lets certificates use them.
let offeredSignatureSchemes: [SignatureScheme] = tls13SchemeMapping.map(\.0) + [
    .RSA_PKCS1_SHA512, .RSA_PKCS1_SHA384, .RSA_PKCS1_SHA256,
]

extension SignatureScheme {
    /// Whether TLS 1.3 allows this scheme in CertificateVerify: no SHA-1 or
    /// older hashes, no RSA PKCS#1, DSA or anonymous. The crate's
    /// `supported_in_tls13`.
    var supportedInTLS13: Bool {
        let hash = UInt8(rawValue >> 8)
        let sign = UInt8(truncatingIfNeeded: rawValue)
        if hash <= 3 { return false }  // none, md5, sha1, sha224
        return !(sign == 0 || sign == 1 || sign == 2)  // anonymous, rsa, dsa
    }
}

/// rustls's `verify_tls13_signature`.
func verifyTLS13SignatureWithWebPKI(message: [UInt8], certificate: [UInt8], signature: DigitallySigned) throws(TLSError) {
    guard signature.scheme.supportedInTLS13,
        let alg = tls13SchemeMapping.first(where: { $0.0 == signature.scheme })?.1
    else {
        throw .peerMisbehaved(.signedHandshakeWithUnadvertisedSigScheme)
    }
    do {
        let cert = try EndEntityCertificate(der: certificate)
        try cert.verifySignature(alg, message: message, signature: signature.signature)
    } catch {
        switch error {
        case .invalidSignatureForPublicKey: throw .invalidCertificate(.badSignature)
        case .unsupportedSignatureAlgorithm, .unsupportedSignatureAlgorithmForPublicKey:
            throw .invalidCertificate(.unsupportedSignatureAlgorithm)
        default: throw .invalidCertificate(.webPKI(error))
        }
    }
}

/// A verifier that accepts any certificate and any signature. For tests
/// only: it makes TLS give no protection against an active attacker.
public struct DangerousAcceptAnyVerifier: ServerCertificateVerifier {
    public init() {}

    public func verifyServerCertificate(
        endEntity: [UInt8], intermediates: [[UInt8]], serverName: ServerName, ocspResponse: [UInt8], now: UnixTime
    ) throws(TLSError) {}

    public func verifyTLS13Signature(message: [UInt8], certificate: [UInt8], signature: DigitallySigned) throws(TLSError) {}

    public var supportedSchemes: [SignatureScheme] { offeredSignatureSchemes }
}
