// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

#if canImport(Glibc)
    import Glibc
#elseif canImport(Musl)
    import Musl
#elseif canImport(Darwin)
    import Darwin
#endif
import WebPKI

/// Settings shared by client connections. The crate's `ClientConfig`.
///
/// ```swift
/// import TLS
/// import WebPKIRoots
///
/// var config = ClientConfig(trustAnchors: WebPKIRoots.tlsServerRoots)
/// config.alpnProtocols = [Array("http/1.1".utf8)]
/// ```
public struct ClientConfig: Sendable {
    /// Decides whether to trust the server.
    public var verifier: any ServerCertificateVerifier
    /// The cipher suites to offer, best first.
    public var cipherSuites: [SupportedCipherSuite] = SupportedCipherSuite.all
    /// The key exchange groups to offer, best first. A key share is sent for
    /// the first only.
    public var keyExchangeGroups: [SupportedKeyExchangeGroup] = SupportedKeyExchangeGroup.all
    /// ALPN protocol names to offer, best first. Empty sends no ALPN
    /// extension.
    public var alpnProtocols: [[UInt8]] = []
    /// Whether to send the server_name extension for DNS names. IP
    /// addresses are never sent, as RFC 6066 requires.
    public var enableSNI = true
    /// The largest TLS record to send, header included, from 32 to 16389
    /// bytes. Nil sends records of up to 16 KiB of plaintext.
    public var maxFragmentSize: Int?
    /// Refuse a server's ALPN choice that wasn't offered. On by default, as
    /// in rustls.
    public var checkSelectedALPN = true
    /// The clock certificates are checked against.
    public var currentTime: @Sendable () -> UnixTime = systemTime

    /// A configuration that checks servers against `trustAnchors` with
    /// ``WebPKIServerVerifier``.
    public init(trustAnchors: [TrustAnchor]) {
        verifier = WebPKIServerVerifier(trustAnchors: trustAnchors)
    }

    /// A configuration with a custom verifier.
    public init(verifier: any ServerCertificateVerifier) {
        self.verifier = verifier
    }

    /// Checks the settings that can be wrong, as the crate's builder does.
    func validate() throws(TLSError) {
        if cipherSuites.isEmpty { throw .general("no cipher suites configured") }
        if keyExchangeGroups.isEmpty { throw .general("no key exchange groups configured") }
        if let size = maxFragmentSize, !(32...(RecordLimits.maxFragmentLength + RecordLimits.headerSize)).contains(size) {
            throw .badMaxFragmentSize
        }
        if alpnProtocols.contains(where: { $0.isEmpty || $0.count > 255 }) {
            throw .general("ALPN protocol names must be 1 to 255 bytes")
        }
    }

    var fragmentLength: Int {
        maxFragmentSize.map { $0 - RecordLimits.headerSize } ?? RecordLimits.maxFragmentLength
    }
}

/// The system clock.
@Sendable func systemTime() -> UnixTime {
    var ts = timespec()
    clock_gettime(CLOCK_REALTIME, &ts)
    return UnixTime(secondsSinceUnixEpoch: UInt64(max(0, ts.tv_sec)))
}
