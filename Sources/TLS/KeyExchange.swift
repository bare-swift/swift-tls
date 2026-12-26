// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Crypto  // swift-crypto links Foundation transitively; this target doesn't import it

/// A key exchange group this client implements. The crate's
/// `SupportedKxGroup`.
public struct SupportedKeyExchangeGroup: Sendable, Hashable, CustomStringConvertible {
    /// The group's IANA identifier.
    public let name: NamedGroup

    /// X25519 (RFC 7748).
    public static let x25519 = SupportedKeyExchangeGroup(name: .x25519)
    /// NIST P-256, uncompressed points.
    public static let secp256r1 = SupportedKeyExchangeGroup(name: .secp256r1)
    /// NIST P-384, uncompressed points.
    public static let secp384r1 = SupportedKeyExchangeGroup(name: .secp384r1)

    /// All implemented groups, best first. The ClientHello carries a key
    /// share for the first group configured only; a server that wants
    /// another group asks for it with a HelloRetryRequest.
    public static let all: [SupportedKeyExchangeGroup] = [x25519, secp256r1, secp384r1]

    public var description: String { name.description }

    /// Generates an ephemeral key pair.
    func start() -> ActiveKeyExchange {
        switch name {
        case .secp256r1:
            let k = P256.KeyAgreement.PrivateKey()
            return ActiveKeyExchange(group: name, privateKey: Array(k.rawRepresentation), publicKey: Array(k.publicKey.x963Representation))
        case .secp384r1:
            let k = P384.KeyAgreement.PrivateKey()
            return ActiveKeyExchange(group: name, privateKey: Array(k.rawRepresentation), publicKey: Array(k.publicKey.x963Representation))
        default:
            let k = Curve25519.KeyAgreement.PrivateKey()
            return ActiveKeyExchange(group: .x25519, privateKey: Array(k.rawRepresentation), publicKey: Array(k.publicKey.rawRepresentation))
        }
    }
}

/// An ephemeral private key waiting for the peer's share. The crate's
/// `ActiveKeyExchange`. The key is kept as bytes, since swift-crypto's key
/// types aren't `Sendable`.
struct ActiveKeyExchange: Sendable {
    let group: NamedGroup
    let privateKey: [UInt8]
    /// The share to send: 32 bytes for X25519, an uncompressed point for
    /// the NIST curves.
    let publicKey: [UInt8]

    init(group: NamedGroup, privateKey: [UInt8], publicKey: [UInt8]) {
        self.group = group
        self.privateKey = privateKey
        self.publicKey = publicKey
    }

    /// A key pair from a known private key, for tests.
    init?(group: NamedGroup, privateKey: [UInt8]) {
        switch group {
        case .x25519:
            guard let k = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey) else { return nil }
            self.init(group: group, privateKey: privateKey, publicKey: Array(k.publicKey.rawRepresentation))
        case .secp256r1:
            guard let k = try? P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey) else { return nil }
            self.init(group: group, privateKey: privateKey, publicKey: Array(k.publicKey.x963Representation))
        case .secp384r1:
            guard let k = try? P384.KeyAgreement.PrivateKey(rawRepresentation: privateKey) else { return nil }
            self.init(group: group, privateKey: privateKey, publicKey: Array(k.publicKey.x963Representation))
        default:
            return nil
        }
    }

    /// Completes the exchange with the peer's share. A malformed share, a
    /// point not on the curve, or an all-zero X25519 result is refused with
    /// `peerMisbehaved(.invalidKeyShare)`, as ring refuses them.
    func complete(_ peer: [UInt8]) throws(TLSError) -> [UInt8] {
        do {
            let secret: SharedSecret
            switch group {
            case .secp256r1:
                guard peer.count == 65, peer.first == 4 else { throw TLSError.peerMisbehaved(.invalidKeyShare) }
                secret = try P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
                    .sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: peer))
            case .secp384r1:
                guard peer.count == 97, peer.first == 4 else { throw TLSError.peerMisbehaved(.invalidKeyShare) }
                secret = try P384.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
                    .sharedSecretFromKeyAgreement(with: P384.KeyAgreement.PublicKey(x963Representation: peer))
            default:
                guard peer.count == 32 else { throw TLSError.peerMisbehaved(.invalidKeyShare) }
                secret = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
                    .sharedSecretFromKeyAgreement(with: Curve25519.KeyAgreement.PublicKey(rawRepresentation: peer))
            }
            let bytes = secret.withUnsafeBytes { Array($0) }
            if group == .x25519, bytes.allSatisfy({ $0 == 0 }) {
                throw TLSError.peerMisbehaved(.invalidKeyShare)
            }
            return bytes
        } catch {
            throw .peerMisbehaved(.invalidKeyShare)
        }
    }
}
