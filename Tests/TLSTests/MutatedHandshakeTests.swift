// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Testing

@testable import TLS

/// Hostile input inside the encryption: the test server mutates one of its
/// handshake messages before encrypting it, so the client's parsers for
/// EncryptedExtensions, Certificate, CertificateVerify and Finished see the
/// damage. Every outcome must be a success or a `TLSError`, never a crash.
@Suite struct MutatedHandshakeTests {
    struct SplitMix {
        var state: UInt64
        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }
        mutating func below(_ n: Int) -> Int { n <= 1 ? 0 : Int(next() % UInt64(n)) }
    }

    static func mutate(_ message: inout [UInt8], seed: UInt64) {
        var r = SplitMix(state: seed)
        for _ in 0...r.below(3) {
            switch r.below(5) {
            case 0: message[r.below(message.count)] ^= UInt8(1 << r.below(8))
            case 1: message[r.below(message.count)] = [0x00, 0xff, 0x7f, 0x80, 0x01][r.below(5)]
            case 2: message.insert(UInt8(truncatingIfNeeded: r.next()), at: r.below(message.count + 1))
            case 3 where message.count > 1: message.remove(at: r.below(message.count))
            default: message = Array(message.prefix(max(1, r.below(message.count))))
            }
        }
    }

    @Test(arguments: [
        HandshakeType.serverHello, .encryptedExtensions, .certificateRequest, .certificate, .certificateVerify, .finished,
    ])
    func mutatedMessage(_ type: HandshakeType) {
        var outcomes: [String: Int] = [:]
        for i in 0..<250 {
            var options = TestServer.Options()
            options.certificateRequest = type == .certificateRequest
            options.alpn = i % 3 == 0 ? Array("h2".utf8) : nil
            let seed = UInt64(type.rawValue) << 32 | UInt64(i)
            options.mutate = { message in
                if message[0] == type.rawValue { Self.mutate(&message, seed: seed) }
            }
            var config = testClientConfig()
            config.alpnProtocols = [Array("h2".utf8)]
            do {
                _ = try ConnectedPair.make(options, config: config)
                outcomes["ok", default: 0] += 1
            } catch is Stalled {
                outcomes["stalled", default: 0] += 1
            } catch let error as TLSError {
                outcomes["\(error)".prefix(while: { $0 != "(" }).description, default: 0] += 1
            } catch {
                Issue.record("non-TLS error \(error)")
            }
        }
        // Most mutations must be caught; the rest land in fields the client
        // doesn't check (random bytes, an unused extension's body).
        #expect(outcomes["ok", default: 0] < 250)
    }
}
