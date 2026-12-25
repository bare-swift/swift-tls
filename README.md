# swift-tls

A TLS 1.3 client for Swift, without I/O. You feed it the bytes that arrive from the server and it gives you the plain text and the bytes to send back, so it works over any transport: swift-net sockets, a test buffer, or your own event loop. It's translated from the client side of the Rust [`rustls`](https://crates.io/crates/rustls) crate (0.23.49), with certificate checks from [swift-webpki](https://github.com/bare-swift/swift-webpki) and cryptography from [swift-crypto](https://github.com/apple/swift-crypto). It's Sendable and uses typed throws.

Part of the [bare-swift](https://github.com/bare-swift) ecosystem. The design is [RFC-0060](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0060-tls-client.md). This is 0.x and stays 0.x until it has had an outside security review.

## Install

```swift
.package(url: "https://github.com/bare-swift/swift-tls.git", from: "0.1.0")
```

```swift
.product(name: "TLS", package: "swift-tls"),
```

## Usage

```swift
import TLS
import WebPKI

let anchors = try rootCertificates.map { try TrustAnchor(trustedCertificate: $0) }
var config = ClientConfig(trustAnchors: anchors)
config.alpnProtocols = [Array("http/1.1".utf8)]

var tls = try ClientConnection(config: config, serverName: try ServerName("example.com"))
try tls.send(Array("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".utf8))

var out: [UInt8] = []
while !tls.hasReceivedCloseNotify {
    out.removeAll(keepingCapacity: true)
    tls.write(into: &out)
    if !out.isEmpty { try socket.write(out) }

    let input = try socket.read()
    if input.isEmpty { try tls.receivedEOF(); break }
    tls.feed(input)
    let plaintext = try tls.read()
    // ...
}
```

`send` before the handshake ends is fine: the plain text is held and sent once the keys are ready. Errors are one `TLSError` enum. When the client refuses something it queues a fatal alert first, so write out what is left before closing the socket.

Trust anchors usually come from a root store, such as swift-webpki-roots (the Mozilla roots) or the system's. `ClientConfig(verifier:)` takes your own `ServerCertificateVerifier`, for pinning or tests.

## What it does

- TLS 1.3 only (RFC 8446). A server that speaks only TLS 1.2 fails with `alertReceived(.protocolVersion)` or `peerIncompatible(.serverDoesNotSupportTLS13)`.
- Cipher suites `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256` and `TLS_CHACHA20_POLY1305_SHA256`, in rustls's order.
- Key exchange with X25519, secp256r1 and secp384r1, including HelloRetryRequest.
- Server signatures with ECDSA P-256 and P-384, RSA-PSS and Ed25519. Certificates may also be signed with RSA PKCS#1 v1.5.
- SNI, ALPN, KeyUpdate in both directions, the RFC 8446 exporter, middlebox compatibility mode.
- A server that asks for a client certificate gets an empty one, as rustls does with no client certificate configured.
- The crate's limits: records up to 2^14 bytes of plain text, handshake messages up to 64 KiB, a Certificate message up to 64 KiB, 32 consecutive empty records, 4 warning alerts and 32 KeyUpdate requests. With AES-GCM the client updates its key on its own every 2^24 records, the AEAD confidentiality limit.

## Not included

- No TLS 1.2, server side, session resumption or 0-RTT, client certificates, ECH, QUIC, or certificate compression (RFC-0060 D1).
- No certificate revocation lists or OCSP stapling. The OCSP response a server sends is passed to the verifier, which ignores it.

## Foundation note

`TLS` doesn't import Foundation. It depends on swift-crypto, which links Foundation on Linux, under RFC-0060's amendment to [RFC-0045](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0045-phase-39-anchor-server-primitives-arc.md) decision D1, which lets the `tls` tier use swift-crypto. No cryptography is written by hand: AES-GCM, ChaCha20-Poly1305, HKDF, X25519, ECDH and the signature checks all come from swift-crypto.

## Tests

124 tests:

- The RFC 8448 example handshakes, sections 3, 5, 6 and 7 (simple, HelloRetryRequest, client authentication requested, compatibility mode). The client is given the RFC's ClientHello and key shares, and every record it writes matches the RFC's byte for byte.
- rustls's unit tests for the key schedule (OpenSSL-generated vectors), HKDF (RFC 5869), the record deframer and handshake joiner (with the crate's `testdata/` files), message decoding and truncation, record limits, the enums, and the client tests in `src/client/test.rs` that don't need resumption, TLS 1.2 or raw public keys.
- A scripted in-memory server that sends good and bad flights: every refusal in the client state machine, and 1,500 mutated handshake messages inside the encryption.
- Handshakes against `openssl s_server` (OpenSSL 3), skipped when it isn't installed: each cipher suite, key exchange group and signature scheme, HelloRetryRequest, ALPN, KeyUpdate, a CertificateRequest, an IP address name, wrong host, expired and untrusted certificates, and a TLS 1.2-only server.

What isn't ported, and why, is in [`Tests/Vectors/EXCEPTIONS.md`](Tests/Vectors/EXCEPTIONS.md).

## License

Apache 2.0 with LLVM exceptions. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
