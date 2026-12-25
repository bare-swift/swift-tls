// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import WebPKI

/// Everything that can go wrong on a TLS connection. The crate's `Error`.
///
/// Once a connection has thrown one of these, it has queued a fatal alert
/// (where the protocol calls for one) and will not process more input.
public enum TLSError: Error, Sendable, Hashable {
    /// A record of a type that isn't allowed at this point arrived.
    case inappropriateMessage(expected: [ContentType], got: ContentType)
    /// A handshake message of a type that isn't allowed at this point arrived.
    case inappropriateHandshakeMessage(expected: [HandshakeType], got: HandshakeType)
    /// The peer sent bytes that don't parse.
    case invalidMessage(InvalidMessage)
    /// The server sent an empty Certificate message.
    case noCertificatesPresented
    /// A record failed to decrypt, or the server's Finished didn't match.
    case decryptError
    /// Encryption failed, or the record sequence number would wrap.
    case encryptError
    /// The peer can't speak the protocol this configuration requires.
    case peerIncompatible(PeerIncompatible)
    /// The peer broke the protocol.
    case peerMisbehaved(PeerMisbehaved)
    /// The peer sent a fatal alert (or a warning alert other than
    /// close_notify and user_canceled).
    case alertReceived(AlertDescription)
    /// The server's certificate or its signature was refused.
    case invalidCertificate(CertificateError)
    /// Application data was written or read before the handshake finished,
    /// where that isn't possible.
    case handshakeNotComplete
    /// A record was larger than the protocol allows.
    case peerSentOversizedRecord
    /// The configuration offered ALPN protocols, the server picked none,
    /// and the configuration requires one.
    case noApplicationProtocol
    /// The configured maximum fragment size is out of range.
    case badMaxFragmentSize
    /// The transport reached end of stream without a close_notify alert.
    case unexpectedEOF
    /// The connection was already closed or failed.
    case connectionClosed
    /// The configuration can't be used, for the reason given.
    case general(String)
}

/// Why bytes from the peer failed to parse. The crate's `InvalidMessage`.
public enum InvalidMessage: Error, Sendable, Hashable {
    case certificatePayloadTooLarge
    case handshakePayloadTooLarge
    case invalidCertRequest
    case noSignatureSchemes
    case invalidCCS
    case invalidContentType
    case invalidEmptyPayload
    case invalidKeyUpdate
    case messageTooLarge
    case messageTooShort
    /// A field ran past the end of its container. The value names it.
    case missingData(String)
    /// Bytes followed the end of a structure. The value names it.
    case trailingData(String)
    /// A message arrived that can never be valid here. The value names it.
    case unexpectedMessage(String)
    case unknownProtocolVersion
    case unsupportedCompression
    case emptyTicketValue
    /// A list that must not be empty was. The value names it.
    case illegalEmptyList(String)
    case illegalEmptyValue
    /// An extension appeared twice in one message. The value is its type.
    case duplicateExtension(UInt16)
    case unknownHelloRetryRequestExtension
    case unknownCertificateExtension
    /// A CertificateStatus that isn't OCSP.
    case invalidCertificateStatusType

    /// The alert sent when this error is found.
    var alert: AlertDescription {
        switch self {
        case .duplicateExtension: return .illegalParameter
        case .unknownHelloRetryRequestExtension: return .unsupportedExtension
        default: return .decodeError
        }
    }
}

/// Ways the peer can break the protocol that this client detects. The
/// crate's `PeerMisbehaved`, limited to the TLS 1.3 client cases.
public enum PeerMisbehaved: Error, Sendable, Hashable {
    case attemptedDowngradeToTLS12WhenTLS13IsSupported
    case badCertChainExtensions
    case disallowedEncryptedExtension
    case duplicateEncryptedExtensions
    case duplicateHelloRetryRequestExtensions
    case duplicateNewSessionTicketExtensions
    case duplicateServerHelloExtensions
    case handshakeHashVariedAfterRetry
    case illegalHelloRetryRequestWithEmptyCookie
    case illegalHelloRetryRequestWithNoChanges
    case illegalHelloRetryRequestWithOfferedGroup
    case illegalHelloRetryRequestWithUnofferedCipherSuite
    case illegalHelloRetryRequestWithUnofferedNamedGroup
    case illegalHelloRetryRequestWithUnsupportedVersion
    case illegalHelloRetryRequestWithWrongSessionID
    case illegalMiddleboxChangeCipherSpec
    case illegalTLSInnerPlaintext
    case invalidKeyShare
    case keyEpochWithPendingFragment
    case messageInterleavedWithHandshakeMessage
    case missingKeyShare
    case selectedDifferentCipherSuiteAfterRetry
    case selectedTLS12UsingTLS13VersionExtension
    case selectedUnofferedApplicationProtocol
    case selectedUnofferedCipherSuite
    case selectedUnofferedCompression
    case selectedUnofferedKxGroup
    case selectedUnofferedPSK
    case selectedUnusableCipherSuiteForVersion
    case serverEchoedCompatibilitySessionID
    case signedHandshakeWithUnadvertisedSigScheme
    case tooManyEmptyFragments
    case tooManyKeyUpdateRequests
    case tooManyWarningAlertsReceived
    case unexpectedCleartextExtension
    case unsolicitedCertExtension
    case unsolicitedEncryptedExtension
    case unsolicitedServerHelloExtension
    case wrongGroupForKeyShare
}

/// Ways the peer's configuration can be incompatible with ours. The crate's
/// `PeerIncompatible`, limited to the TLS 1.3 client cases.
public enum PeerIncompatible: Error, Sendable, Hashable {
    case keyShareExtensionRequired
    case noCertificateRequestSignatureSchemesInCommon
    case noCipherSuitesInCommon
    case noKxGroupsInCommon
    case noSignatureSchemesInCommon
    /// The server selected TLS 1.2 or earlier. This client speaks TLS 1.3
    /// only.
    case serverDoesNotSupportTLS13
    case supportedVersionsExtensionRequired
    case serverSentHelloRetryRequestWithUnknownExtension
}

/// Why the server's certificate was refused. The crate's `CertificateError`,
/// carrying the certificate library's own error where there is one.
public enum CertificateError: Error, Sendable, Hashable {
    /// Path building, validity or name checking failed.
    case webPKI(WebPKIError)
    /// The CertificateVerify signature didn't verify.
    case badSignature
    /// The server's key can't make signatures of the scheme it used.
    case unsupportedSignatureAlgorithm
    /// A custom verifier refused the certificate. The value says why.
    case other(String)

    /// The alert a client sends for this error, as rustls chooses it
    /// (`pki_error` and `From<CertificateError> for AlertDescription`).
    var alert: AlertDescription {
        switch self {
        case .badSignature, .unsupportedSignatureAlgorithm: return .decryptError
        case .other: return .certificateUnknown
        case .webPKI(let error):
            switch error {
            case .badDER, .badDERTime, .trailingData, .unsupportedCriticalExtension, .certNotValidForName:
                return .badCertificate
            case .certExpired, .certNotValidYet, .invalidCertValidity:
                return .certificateExpired
            case .unknownIssuer:
                return .unknownCA
            case .invalidSignatureForPublicKey, .unsupportedSignatureAlgorithm,
                .unsupportedSignatureAlgorithmForPublicKey:
                return .decryptError
            case .requiredEKUNotFound:
                return .unsupportedCertificate
            default:
                return .certificateUnknown
            }
        }
    }
}
