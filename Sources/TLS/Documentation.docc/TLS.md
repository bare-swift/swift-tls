# ``TLS``

A TLS 1.3 client without I/O, translated from the client side of the Rust `rustls` crate.

## Overview

``ClientConnection`` runs the TLS 1.3 handshake and record layer over bytes you move
yourself. Feed it what arrives from the server with ``ClientConnection/feed(_:)``, read the
plain text with ``ClientConnection/read(maxBytes:)``, queue plain text with
``ClientConnection/send(_:)``, and write out what ``ClientConnection/write(into:maxBytes:)``
gives you. Nothing blocks and nothing touches a socket, so the same connection works over
swift-net, an event loop, or a test buffer.

```swift
import TLS
import WebPKI

let anchors = try rootCertificates.map { try TrustAnchor(trustedCertificate: $0) }
var config = ClientConfig(trustAnchors: anchors)
config.alpnProtocols = [Array("http/1.1".utf8)]

var tls = try ClientConnection(config: config, serverName: try ServerName("example.com"))
try tls.send(Array("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8))

var out: [UInt8] = []
tls.write(into: &out)        // the ClientHello; send it
tls.feed(bytesFromServer)    // the server's flight
let plaintext = try tls.read()
```

The server's certificate chain is checked against the trust anchors with swift-webpki, and
its name against the ``ClientConnection/serverName``. Supply your own
``ServerCertificateVerifier`` with ``ClientConfig/init(verifier:)`` to add checks such as
pinning.

Errors are ``TLSError``. When the client refuses something it queues a fatal alert first,
so write out what's left before closing the transport. At the end of the stream call
``ClientConnection/receivedEOF()``: it throws ``TLSError/unexpectedEOF`` if the server
didn't send close_notify, which can mean the data was cut short.

## Scope

TLS 1.3 only, client only: no TLS 1.2, resumption, 0-RTT or client certificates. Cipher
suites AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305; key exchange with X25519,
secp256r1 and secp384r1; server signatures with ECDSA, RSA-PSS and Ed25519. Cryptography
comes from swift-crypto.

## Topics

### Connections

- ``ClientConnection``
- ``ClientConfig``

### Certificate verification

- ``ServerCertificateVerifier``
- ``WebPKIServerVerifier``
- ``DangerousAcceptAnyVerifier``
- ``DigitallySigned``

### Algorithms

- ``SupportedCipherSuite``
- ``SupportedKeyExchangeGroup``

### Errors

- ``TLSError``
- ``InvalidMessage``
- ``PeerMisbehaved``
- ``PeerIncompatible``
- ``CertificateError``

### Protocol values

- ``AlertDescription``
- ``HandshakeType``
- ``ContentType``
- ``ProtocolVersion``
- ``CipherSuite``
- ``SignatureScheme``
- ``NamedGroup``
- ``ExtensionType``
