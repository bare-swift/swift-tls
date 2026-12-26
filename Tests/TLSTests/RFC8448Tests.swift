// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

import Testing
import WebPKI

@testable import TLS

/// Replays the example handshakes in RFC 8448 against `ClientConnection`.
///
/// The client is given the RFC's ClientHello bytes and key shares, so every
/// record it writes must equal the RFC's byte for byte, and every server
/// record must decrypt and pass its checks. The RFC's server certificate has
/// a 1024-bit RSA key, which no verifier accepts, so these tests skip
/// certificate checks. Section 4 (resumption and 0-RTT) is not replayed: the
/// client does not support resumption.
@Suite struct RFC8448Tests {
    func records(_ bytes: [UInt8]) -> [[UInt8]] {
        var out: [[UInt8]] = []
        var i = 0
        while i + 5 <= bytes.count {
            let n = Int(bytes[i + 3]) << 8 | Int(bytes[i + 4])
            out.append(Array(bytes[i..<(i + 5 + n)]))
            i += 5 + n
        }
        return out
    }

    /// Replays section `number`. For a client record whose index is in
    /// `skipClientRecords`, whatever this client wrote at that point is
    /// dropped instead of compared: in section 6 the RFC client sends a
    /// certificate and CertificateVerify, where this client, which has no
    /// client certificates, sends an empty Certificate. The application
    /// traffic keys do not depend on that flight, so the records after it
    /// still match.
    func replay(_ number: String, skipClientRecords: Set<Int> = []) throws {
        let steps = try #require(rfc8448Trace[number])
        let config = ClientConfig(verifier: DangerousAcceptAnyVerifier())
        var keys: [ActiveKeyExchange] = []
        var hellos: [[UInt8]] = []
        for step in steps where step.actor == "client" {
            if step.label == "private key" {
                let group: NamedGroup = step.action.contains("P-256") ? .secp256r1 : .x25519
                keys.append(try #require(ActiveKeyExchange(group: group, privateKey: step.bytes)))
            } else if step.label == "public key", let key = keys.last {
                #expect(key.publicKey == step.bytes)
            } else if step.label == "ClientHello" {
                hellos.append(step.bytes)
            }
        }
        var tls = try ClientConnection(
            config: config, serverName: try ServerName("server"), rawClientHello: hellos[0], keyShare: keys[0])
        if hellos.count > 1 {
            tls.testRetry = (hellos[1], keys[1])
        }
        var pending: [[UInt8]] = []
        var payload: [UInt8] = []
        var clientRecord = 0
        for step in steps {
            if step.label == "payload" { payload = step.bytes }
            guard step.label == "complete record" else { continue }
            if step.actor == "server" {
                tls.feed(step.bytes)
                try tls.process()
                if step.action.contains("application_data") {
                    #expect(try tls.read() == payload)
                }
                if step.action.contains("alert") {
                    #expect(tls.hasReceivedCloseNotify)
                }
                continue
            }
            if step.action.contains("application_data") {
                try tls.send(payload)
            } else if step.action.contains("alert") {
                tls.close()
            }
            var out: [UInt8] = []
            _ = tls.write(into: &out)
            pending += records(out)
            // This client always sends the middlebox CCS; the RFC client
            // sends it only in section 7.
            if step.bytes[0] != 0x14 {
                while let first = pending.first, first[0] == 0x14 { pending.removeFirst() }
            }
            if skipClientRecords.contains(clientRecord) {
                #expect(!pending.isEmpty)
                pending.removeAll()
            } else {
                let ours = try #require(pending.first, "no record for client step \(clientRecord) in section \(number)")
                pending.removeFirst()
                #expect(ours == step.bytes, "client record \(clientRecord) in section \(number)")
            }
            clientRecord += 1
        }
        #expect(!tls.isHandshaking)
        #expect(pending.isEmpty)
    }

    @Test func simple1RTT() throws {
        try replay("3")
    }

    @Test func helloRetryRequest() throws {
        try replay("5")
    }

    @Test func clientAuthentication() throws {
        try replay("6", skipClientRecords: [1])
    }

    @Test func compatibilityMode() throws {
        try replay("7")
    }

    @Test func trafficKeyDerivation() throws {
        // Every "derive ... traffic keys" step in sections 3, 5, 6 and 7:
        // PRK, key info, key expanded, iv info, iv expanded.
        for number in ["3", "5", "6", "7"] {
            let steps = try #require(rfc8448Trace[number])
            for (i, step) in steps.enumerated() where step.label == "key expanded" {
                let prk = steps[i - 2]
                try #require(prk.label == "PRK")
                let key = HashAlgorithm.sha256.expandLabel(secret: prk.bytes, label: "key", context: [], length: 16)
                let iv = HashAlgorithm.sha256.expandLabel(secret: prk.bytes, label: "iv", context: [], length: 12)
                #expect(key == step.bytes)
                #expect(iv == steps[i + 2].bytes)
            }
        }
    }
}
