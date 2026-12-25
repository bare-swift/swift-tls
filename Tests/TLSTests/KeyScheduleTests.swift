// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Testing

@testable import TLS

/// Ports of the unit tests in rustls `src/tls13/key_schedule.rs` and
/// `src/crypto/tls13.rs`.
@Suite struct KeyScheduleTests {
    @Test func emptyHash() {
        #expect(HashAlgorithm.sha256.hash([]) == hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"))
        #expect(
            HashAlgorithm.sha384.hash([])
                == hex("38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"))
    }

    /// `test_vectors`: generated with OpenSSL. The crate checks the keys by
    /// sealing zeros with them; these compare the keys directly.
    @Test func testVectors() {
        let hsStartHash = hex("ec147a06dea3c8846c02b2238e41bddc9d89f9aea17b5efd4d7482af75881c0a")
        let hsFullHash = hex("751a3d4a14dfabeb68e92ca5918e2408b9bcb0748982ec9c3230ac30bbeb23e2")
        let ecdheSecret = hex("e7b8fef8903b520cb9a18971b69dd45dca53ce2f12bf3bef9315e31271df4b40")
        let suite = SupportedCipherSuite.TLS13_AES_128_GCM_SHA256

        var ks = KeySchedule(hash: .sha256)
        ks.inputSecret(ecdheSecret)

        let clientHTS = ks.clientHandshakeTrafficSecret(hsStartHash)
        #expect(clientHTS == hex("617b35076b9d0e08cf731d94a86614784109ef255551921dd46e040135cf46ab"))
        let clientHTSKeys = TrafficKeys(secret: clientHTS, suite: suite)
        #expect(clientHTSKeys.key == hex("62d0dd00f69619d3b8193ab4a09585a7"))
        #expect(clientHTSKeys.iv == hex("fff75df5ad35d5cb3c53f3a9"))

        let serverHTS = ks.serverHandshakeTrafficSecret(hsStartHash)
        #expect(serverHTS == hex("fcf7dfe64fa2c04f6235387f434e01422336d9c039de6847a0b9ddcf29a88759"))
        let serverHTSKeys = TrafficKeys(secret: serverHTS, suite: suite)
        #expect(serverHTSKeys.key == hex("0467f316a805b8c497ee67047bbcbc54"))
        #expect(serverHTSKeys.iv == hex("de83a73e9d814b04c48b7809"))

        ks.inputEmpty()

        let clientATS = ks.clientApplicationTrafficSecret(hsFullHash)
        #expect(clientATS == hex("c14a6d7976d8102b5a0c9951493fee87dcaff82c24cab214e8be71a8206dbda5"))
        let clientATSKeys = TrafficKeys(secret: clientATS, suite: suite)
        #expect(clientATSKeys.key == hex("cc9f5f980b5f10306cbad7be98d7572e"))
        #expect(clientATSKeys.iv == hex("b80929e8d02c70f61162ed6b"))

        let serverATS = ks.serverApplicationTrafficSecret(hsFullHash)
        #expect(serverATS == hex("2c907738d3f83702d1e4598f4848531d9f9365491b9f7f52c822290d4c232192"))
        let serverATSKeys = TrafficKeys(secret: serverATS, suite: suite)
        #expect(serverATSKeys.key == hex("0cb29562d8d88f48b02cbfbed7e62bb3"))
        #expect(serverATSKeys.iv == hex("0db28f988586a1b7e4d5c69c"))
    }

    // RFC 5869 appendix A, minus the SHA-1 cases.

    @Test func hkdfCase1() {
        let prk = HashAlgorithm.sha256.extract(salt: hex("000102030405060708090a0b0c"), ikm: [UInt8](repeating: 0x0b, count: 22))
        let okm = HashAlgorithm.sha256.expand(prk: prk, info: hex("f0f1f2f3f4f5f6f7f8f9"), length: 42)
        #expect(okm == hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"))
    }

    @Test func hkdfCase2() {
        let ikm = (0x00...0x4f).map { UInt8($0) }
        let salt = (0x60...0xaf).map { UInt8($0) }
        let info = (0xb0...0xff).map { UInt8($0) }
        let okm = HashAlgorithm.sha256.expand(prk: HashAlgorithm.sha256.extract(salt: salt, ikm: ikm), info: info, length: 82)
        #expect(
            okm
                == hex(
                    "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
                ))
    }

    @Test func hkdfCase3() {
        let prk = HashAlgorithm.sha256.extract(salt: [], ikm: [UInt8](repeating: 0x0b, count: 22))
        let okm = HashAlgorithm.sha256.expand(prk: prk, info: [], length: 42)
        #expect(okm == hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"))
    }

    /// `test_salt_not_provided`: no salt means a hash-length string of zeros.
    @Test func hkdfSaltNotProvided() {
        let prk = HashAlgorithm.sha384.extract(salt: [UInt8](repeating: 0, count: 48), ikm: [UInt8](repeating: 0x0b, count: 40))
        let okm = HashAlgorithm.sha384.expand(prk: prk, info: Array("hello".utf8), length: 96)
        #expect(
            okm
                == hex(
                    "d545dd3aff5b1946d486fdb8d8882ee01cc1a548b60575e4d75d0f5f2340ee6c9e7c65d0ee79dbb2071d66a550c48aa393868b7c69416b3e614498b8c2fc8282aecd46cfb147dcd0690d19ade66c70fe879204b6822d977e46804ce57672b4b8"
                ))
    }

    /// `test_output_length_bounds`, at the only place a caller picks the
    /// length: the exporter.
    @Test func exporterOutputLengthBounds() throws {
        let tls = try ConnectedPair.make()
        #expect(try tls.client.exportKeyingMaterial(label: Array("x".utf8), context: nil, length: 32 * 255).count == 32 * 255)
        #expect(throws: TLSError.general("exporting too much")) {
            try tls.client.exportKeyingMaterial(label: Array("x".utf8), context: nil, length: 32 * 255 + 1)
        }
        #expect(throws: TLSError.general("exporting too much")) {
            try tls.client.exportKeyingMaterial(label: [UInt8](repeating: 0x61, count: 250), context: nil, length: 32)
        }
    }
}
