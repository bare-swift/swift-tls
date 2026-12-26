# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the package uses [Semantic Versioning](https://semver.org/).

## [0.1.0]  2026-12-26

### Added

- First release: a sans-IO TLS 1.3 client, a port of the client side of `rustls` 0.23.49 (RFC-0060, Phase 68).
- `ClientConnection`: `feed(_:)`, `process()`, `read(maxBytes:)`, `send(_:)`, `write(into:maxBytes:)`, `close()`, `receivedEOF()`, `requestKeyUpdate()` and `exportKeyingMaterial(label:context:length:)`, plus the negotiated cipher suite, group, ALPN protocol and peer certificates.
- `ClientConfig`: trust anchors or a custom `ServerCertificateVerifier`, cipher suites, key exchange groups, ALPN, SNI, maximum fragment size and the clock.
- `WebPKIServerVerifier` (swift-webpki with swift-crypto's algorithms) and `DangerousAcceptAnyVerifier` for tests.
- Cipher suites AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305; X25519, secp256r1 and secp384r1; ECDSA, RSA-PSS and Ed25519 signatures.
- `TLSError` with the crate's `InvalidMessage`, `PeerMisbehaved`, `PeerIncompatible` and `CertificateError` cases that a TLS 1.3 client can hit, and the alert each one sends.
- 124 tests, including the RFC 8448 traces byte for byte and handshakes against `openssl s_server`. See `Tests/Vectors/EXCEPTIONS.md` for what differs from upstream.
