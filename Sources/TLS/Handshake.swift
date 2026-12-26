// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

// Handshake message encodings: the parts of rustls's `msgs/handshake.rs` that a
// TLS 1.3 client sends or receives.

/// The `random` a server sends in place of a ServerHello random to make the
/// message a HelloRetryRequest (RFC 8446 § 4.1.3).
let helloRetryRequestRandom: [UInt8] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
]

/// The largest certificate or certificate list entry accepted.
let certificateMaxSizeLimit = 0x1_0000

extension Reader {
    mutating func payloadNonEmpty(_ length: ListLength) throws(InvalidMessage) -> [UInt8] {
        let p = try payload(length)
        if p.isEmpty { throw .illegalEmptyValue }
        return p
    }

    mutating func sessionID() throws(InvalidMessage) -> [UInt8] {
        let n = Int(try u8())
        if n > 32 { throw .trailingData("SessionID") }
        guard let b = take(n) else { throw .missingData("SessionID") }
        return Array(b)
    }

    mutating func random() throws(InvalidMessage) -> [UInt8] {
        guard let b = take(32) else { throw .missingData("Random") }
        return Array(b)
    }

    /// Reads a u16-length list of items, each read by `item`.
    mutating func list<T>(
        _ length: ListLength,
        _ item: (inout Reader) throws(InvalidMessage) -> T
    ) throws(InvalidMessage) -> [T] {
        var sub = try lengthPrefixed(length)
        var out: [T] = []
        while sub.anyLeft { out.append(try item(&sub)) }
        return out
    }
}

/// One extension, unparsed.
struct RawExtension: Hashable {
    var type: ExtensionType
    var body: [UInt8]
}

/// Reads an extension block. `onUnknown` decides what an extension that
/// `known` doesn't list does: rustls drops unknown extensions after a
/// duplicate check in most messages and refuses them in HelloRetryRequest and
/// Certificate entries.
func readExtensions(
    _ r: inout Reader,
    known: Set<ExtensionType>,
    onUnknown: (ExtensionType) throws(InvalidMessage) -> Void = { _ in }
) throws(InvalidMessage) -> (known: [ExtensionType: [UInt8]], unknown: [ExtensionType], order: [ExtensionType]) {
    var out: [ExtensionType: [UInt8]] = [:]
    var unknown: [ExtensionType] = []
    var seenUnknown: Set<UInt16> = []
    var order: [ExtensionType] = []
    var sub = try r.lengthPrefixed(.u16)
    while sub.anyLeft {
        let type = ExtensionType(rawValue: try sub.u16("ExtensionType"))
        let body = try sub.payload(.u16)
        order.append(type)
        if known.contains(type) {
            if out[type] != nil { throw .duplicateExtension(type.rawValue) }
            out[type] = body
        } else {
            try onUnknown(type)
            if !seenUnknown.insert(type.rawValue).inserted { throw .duplicateExtension(type.rawValue) }
            unknown.append(type)
        }
    }
    return (out, unknown, order)
}

/// Parses one known extension body completely.
func parseExtension<T>(
    _ body: [UInt8],
    _ name: String,
    _ parse: (inout Reader) throws(InvalidMessage) -> T
) throws(InvalidMessage) -> T {
    var r = Reader(body)
    let v = try parse(&r)
    try r.expectEmpty(name)
    return v
}

// MARK: - ClientHello

struct KeyShareEntry: Hashable {
    var group: NamedGroup
    var payload: [UInt8]

    static func read(_ r: inout Reader) throws(InvalidMessage) -> KeyShareEntry {
        let group = NamedGroup(rawValue: try r.u16("NamedGroup"))
        let payload = try r.payloadNonEmpty(.u16)
        return KeyShareEntry(group: group, payload: payload)
    }

    func encode(_ w: inout Writer) {
        w.u16(group.rawValue)
        w.payload(.u16, payload)
    }
}

/// The ClientHello this client sends. Extensions are written in a fixed
/// order; rustls shuffles them, which a fixed order doesn't weaken.
struct ClientHello {
    var random: [UInt8]
    var sessionID: [UInt8]
    var cipherSuites: [CipherSuite]
    var serverName: String?
    var namedGroups: [NamedGroup]
    var signatureSchemes: [SignatureScheme]
    var alpnProtocols: [[UInt8]]
    var keyShares: [KeyShareEntry]
    var cookie: [UInt8]?

    /// The handshake message body, without the handshake header.
    func encode() -> [UInt8] {
        var w = Writer()
        w.u16(ProtocolVersion.tlsV1_2.rawValue)
        w.append(random)
        w.payload(.u8, sessionID)
        w.lengthPrefixed(.u16) { w in for s in cipherSuites { w.u16(s.rawValue) } }
        w.payload(.u8, [0])  // null compression only
        w.lengthPrefixed(.u16) { w in
            if let serverName {
                w.u16(ExtensionType.serverName.rawValue)
                w.lengthPrefixed(.u16) { w in
                    w.lengthPrefixed(.u16) { w in
                        w.u8(0)  // host_name
                        w.payload(.u16, Array(serverName.utf8))
                    }
                }
            }
            w.u16(ExtensionType.ellipticCurves.rawValue)
            w.lengthPrefixed(.u16) { w in
                w.lengthPrefixed(.u16) { w in for g in namedGroups { w.u16(g.rawValue) } }
            }
            w.u16(ExtensionType.signatureAlgorithms.rawValue)
            w.lengthPrefixed(.u16) { w in
                w.lengthPrefixed(.u16) { w in for s in signatureSchemes { w.u16(s.rawValue) } }
            }
            if !alpnProtocols.isEmpty {
                w.u16(ExtensionType.applicationLayerProtocolNegotiation.rawValue)
                w.lengthPrefixed(.u16) { w in
                    w.lengthPrefixed(.u16) { w in for p in alpnProtocols { w.payload(.u8, p) } }
                }
            }
            w.u16(ExtensionType.supportedVersions.rawValue)
            w.lengthPrefixed(.u16) { w in
                w.lengthPrefixed(.u8) { w in w.u16(ProtocolVersion.tlsV1_3.rawValue) }
            }
            if let cookie {
                w.u16(ExtensionType.cookie.rawValue)
                w.lengthPrefixed(.u16) { w in w.payload(.u16, cookie) }
            }
            w.u16(ExtensionType.keyShare.rawValue)
            w.lengthPrefixed(.u16) { w in
                w.lengthPrefixed(.u16) { w in for k in keyShares { k.encode(&w) } }
            }
        }
        return w.bytes
    }
}

// MARK: - ServerHello and HelloRetryRequest

/// The extensions a server may put in ServerHello, HelloRetryRequest or
/// EncryptedExtensions that this client understands. The crate's
/// `ServerExtensions`, minus TLS 1.2, QUIC and ECH.
struct ServerExtensions {
    var serverNameAck = false
    var selectedProtocol: [UInt8]?
    var keyShare: KeyShareEntry?
    var presharedKey: UInt16?
    var selectedVersion: ProtocolVersion?
    var earlyDataAck = false
    var others: [ExtensionType] = []
    var unknown: [ExtensionType] = []

    static let known: Set<ExtensionType> = [
        .serverName, .applicationLayerProtocolNegotiation, .keyShare, .preSharedKey, .supportedVersions,
        .earlyData, .ecPointFormats, .sessionTicket, .renegotiationInfo, .clientCertificateType,
        .serverCertificateType, .extendedMasterSecret, .statusRequest, .transportParameters,
        .transportParametersDraft, .ticketRequest, .encryptedClientHello,
    ]

    static func read(_ r: inout Reader) throws(InvalidMessage) -> ServerExtensions {
        let (exts, unknown, _) = try readExtensions(&r, known: known)
        var out = ServerExtensions()
        out.unknown = unknown
        for (type, body) in exts {
            switch type {
            case .serverName, .earlyData:
                try parseExtension(body, "ServerExtensions") { (_: inout Reader) throws(InvalidMessage) in }
                if type == .serverName { out.serverNameAck = true } else { out.earlyDataAck = true }
            case .applicationLayerProtocolNegotiation:
                out.selectedProtocol = try parseExtension(body, "SingleProtocolName") { r throws(InvalidMessage) in
                    var sub = try r.lengthPrefixed(.nonZeroU16(empty: .illegalEmptyList("ProtocolNames")))
                    let name = try sub.payloadNonEmpty(.u8)
                    try sub.expectEmpty("SingleProtocolName")
                    return name
                }
            case .keyShare:
                out.keyShare = try parseExtension(body, "ServerExtensions") { r throws(InvalidMessage) in
                    try KeyShareEntry.read(&r)
                }
            case .preSharedKey:
                out.presharedKey = try parseExtension(body, "ServerExtensions") { r throws(InvalidMessage) in try r.u16() }
            case .supportedVersions:
                out.selectedVersion = try parseExtension(body, "ServerExtensions") { r throws(InvalidMessage) in
                    ProtocolVersion(rawValue: try r.u16("ProtocolVersion"))
                }
            default:
                try checkOtherServerExtension(type, body)
                out.others.append(type)
            }
        }
        return out
    }

    /// Decodes the extensions a TLS 1.3 client never asks for, so a
    /// malformed one fails as it does in the crate, though a well-formed one
    /// is refused later as unsolicited.
    static func checkOtherServerExtension(_ type: ExtensionType, _ body: [UInt8]) throws(InvalidMessage) {
        try parseExtension(body, "ServerExtensions") { r throws(InvalidMessage) in
            switch type {
            case .ecPointFormats:
                var list = try r.lengthPrefixed(.u8)
                _ = list.rest()
            case .renegotiationInfo:
                _ = try r.payload(.u8)
            case .clientCertificateType, .serverCertificateType, .ticketRequest:
                _ = try r.u8()
            case .transportParameters, .transportParametersDraft:
                _ = r.rest()
            case .encryptedClientHello:
                // retry_configs: ECHConfig entries, each a version and its
                // contents. The contents aren't decoded (see EXCEPTIONS.md).
                var list = try r.lengthPrefixed(.u16)
                while list.anyLeft {
                    _ = try list.u16("EchVersion")
                    _ = try list.payload(.u16)
                }
            default:
                // session_ticket, extended_master_secret, status_request:
                // empty acknowledgements.
                break
            }
        }
    }

    /// Every extension type present, known or not: the crate's
    /// `collect_used` plus `unknown_extensions`.
    var allTypes: [ExtensionType] { knownTypes + unknown }

    /// The known extension types present. The crate's `only_contains` and
    /// `contains_any` look only at these.
    var knownTypes: [ExtensionType] {
        var t: [ExtensionType] = others
        if serverNameAck { t.append(.serverName) }
        if selectedProtocol != nil { t.append(.applicationLayerProtocolNegotiation) }
        if keyShare != nil { t.append(.keyShare) }
        if presharedKey != nil { t.append(.preSharedKey) }
        if selectedVersion != nil { t.append(.supportedVersions) }
        if earlyDataAck { t.append(.earlyData) }
        return t
    }
}

struct ServerHello {
    var legacyVersion: ProtocolVersion
    var random: [UInt8]
    var sessionID: [UInt8]
    var cipherSuite: CipherSuite
    var compressionMethod: UInt8
    var extensions: ServerExtensions
}

struct HelloRetryRequest {
    var legacyVersion: ProtocolVersion
    var sessionID: [UInt8]
    var cipherSuite: CipherSuite
    var keyShare: NamedGroup?
    var cookie: [UInt8]?
    var supportedVersions: ProtocolVersion?
    var hasEncryptedClientHello: Bool
    var order: [ExtensionType]
}

// MARK: - Certificate, CertificateRequest, CertificateVerify, NewSessionTicket

struct CertificateEntry {
    var certificate: [UInt8]
    var hasStatus: Bool
}

struct CertificatePayloadTLS13 {
    var context: [UInt8]
    var entries: [CertificateEntry]

    static func read(_ r: inout Reader) throws(InvalidMessage) -> CertificatePayloadTLS13 {
        let context = try r.payload(.u8)
        let entries = try r.list(.u24(max: certificateMaxSizeLimit, error: .certificatePayloadTooLarge)) {
            r throws(InvalidMessage) in
            var cert = try r.lengthPrefixed(.u24(max: .max, error: .certificatePayloadTooLarge))
            let der = Array(cert.rest())
            let (exts, _, _) = try readExtensions(&r, known: [.statusRequest]) { _ throws(InvalidMessage) in
                throw InvalidMessage.unknownCertificateExtension
            }
            if let status = exts[.statusRequest] {
                try parseExtension(status, "CertificateExtensions") { r throws(InvalidMessage) in
                    guard try r.u8() == 1 else { throw InvalidMessage.invalidCertificateStatusType }
                    _ = try r.payloadNonEmpty(.u24(max: .max, error: .messageTooLarge))
                }
            }
            return CertificateEntry(certificate: der, hasStatus: exts[.statusRequest] != nil)
        }
        return CertificatePayloadTLS13(context: context, entries: entries)
    }

    func encode() -> [UInt8] {
        var w = Writer()
        w.payload(.u8, context)
        w.lengthPrefixed(.u24(max: certificateMaxSizeLimit, error: .certificatePayloadTooLarge)) { w in
            for e in entries {
                w.payload(.u24(max: .max, error: .certificatePayloadTooLarge), e.certificate)
                w.payload(.u16, [])
            }
        }
        return w.bytes
    }
}

struct CertificateRequestTLS13 {
    var context: [UInt8]
    var signatureAlgorithms: [SignatureScheme]?

    static func read(_ r: inout Reader) throws(InvalidMessage) -> CertificateRequestTLS13 {
        let context = try r.payload(.u8)
        let (exts, _, _) = try readExtensions(
            &r, known: [.signatureAlgorithms, .certificateAuthorities, .compressCertificate])
        var schemes: [SignatureScheme]?
        if let body = exts[.signatureAlgorithms] {
            schemes = try parseExtension(body, "CertificateRequestExtensions") { r throws(InvalidMessage) in
                try r.list(.nonZeroU16(empty: .noSignatureSchemes)) { r throws(InvalidMessage) in
                    SignatureScheme(rawValue: try r.u16("SignatureScheme"))
                }
            }
        }
        return CertificateRequestTLS13(context: context, signatureAlgorithms: schemes)
    }
}

extension DigitallySigned {
    static func read(_ r: inout Reader) throws(InvalidMessage) -> DigitallySigned {
        let scheme = SignatureScheme(rawValue: try r.u16("SignatureScheme"))
        let sig = try r.payload(.u16)
        return DigitallySigned(scheme: scheme, signature: sig)
    }
}

struct NewSessionTicketTLS13 {
    var lifetime: UInt32
    var ageAdd: UInt32
    var nonce: [UInt8]
    var ticket: [UInt8]
    var maxEarlyDataSize: UInt32?

    static func read(_ r: inout Reader) throws(InvalidMessage) -> NewSessionTicketTLS13 {
        let lifetime = try r.u32()
        let ageAdd = try r.u32()
        let nonce = try r.payload(.u8)
        let ticket = try r.payload(.u16)
        if ticket.isEmpty { throw .emptyTicketValue }
        let (exts, _, _) = try readExtensions(&r, known: [.earlyData])
        var maxEarly: UInt32?
        if let body = exts[.earlyData] {
            maxEarly = try parseExtension(body, "NewSessionTicketExtensions") { r throws(InvalidMessage) in try r.u32() }
        }
        return NewSessionTicketTLS13(lifetime: lifetime, ageAdd: ageAdd, nonce: nonce, ticket: ticket, maxEarlyDataSize: maxEarly)
    }
}

// MARK: - Handshake message framing

enum HandshakePayload {
    case serverHello(ServerHello)
    case helloRetryRequest(HelloRetryRequest)
    case encryptedExtensions(ServerExtensions)
    case certificate(CertificatePayloadTLS13)
    case certificateRequest(CertificateRequestTLS13)
    case certificateVerify(DigitallySigned)
    case finished([UInt8])
    case newSessionTicket(NewSessionTicketTLS13)
    case keyUpdate(UInt8)
    /// A message this client never accepts; kept so the state machine can
    /// name it in an error.
    case other(HandshakeType)

    var type: HandshakeType {
        switch self {
        case .serverHello: return .serverHello
        case .helloRetryRequest: return .helloRetryRequest
        case .encryptedExtensions: return .encryptedExtensions
        case .certificate: return .certificate
        case .certificateRequest: return .certificateRequest
        case .certificateVerify: return .certificateVerify
        case .finished: return .finished
        case .newSessionTicket: return .newSessionTicket
        case .keyUpdate: return .keyUpdate
        case .other(let t): return t
        }
    }
}

/// Parses one handshake message (header included), as the crate's
/// `HandshakeMessagePayload::read_version` does for TLS 1.3.
func readHandshakeMessage(_ bytes: ArraySlice<UInt8>) throws(InvalidMessage) -> HandshakePayload {
    var r = Reader(bytes)
    let type = HandshakeType(rawValue: try r.u8("HandshakeType"))
    let length = try r.u24()
    var sub = try r.sub(length)
    let payload: HandshakePayload
    switch type {
    case .serverHello:
        let version = ProtocolVersion(rawValue: try sub.u16("ProtocolVersion"))
        let random = try sub.random()
        let sessionID = try sub.sessionID()
        let suite = CipherSuite(rawValue: try sub.u16("CipherSuite"))
        let compression = try sub.u8("Compression")
        if random == helloRetryRequestRandom {
            if compression != 0 { throw .unsupportedCompression }
            var keyShare: NamedGroup?
            var cookie: [UInt8]?
            var versions: ProtocolVersion?
            let (exts, _, order) = try readExtensions(
                &sub, known: [.keyShare, .cookie, .supportedVersions, .encryptedClientHello]
            ) { _ throws(InvalidMessage) in throw InvalidMessage.unknownHelloRetryRequestExtension }
            if let b = exts[.keyShare] {
                keyShare = try parseExtension(b, "HelloRetryRequestExtensions") { r throws(InvalidMessage) in
                    NamedGroup(rawValue: try r.u16("NamedGroup"))
                }
            }
            if let b = exts[.cookie] {
                cookie = try parseExtension(b, "HelloRetryRequestExtensions") { r throws(InvalidMessage) in
                    try r.payloadNonEmpty(.u16)
                }
            }
            if let b = exts[.supportedVersions] {
                versions = try parseExtension(b, "HelloRetryRequestExtensions") { r throws(InvalidMessage) in
                    ProtocolVersion(rawValue: try r.u16("ProtocolVersion"))
                }
            }
            payload = .helloRetryRequest(
                HelloRetryRequest(
                    legacyVersion: version, sessionID: sessionID, cipherSuite: suite, keyShare: keyShare,
                    cookie: cookie, supportedVersions: versions,
                    hasEncryptedClientHello: exts[.encryptedClientHello] != nil, order: order))
        } else {
            let extensions = sub.anyLeft ? try ServerExtensions.read(&sub) : ServerExtensions()
            payload = .serverHello(
                ServerHello(
                    legacyVersion: version, random: random, sessionID: sessionID, cipherSuite: suite,
                    compressionMethod: compression, extensions: extensions))
        }
    case .encryptedExtensions:
        payload = .encryptedExtensions(try ServerExtensions.read(&sub))
    case .certificate:
        payload = .certificate(try CertificatePayloadTLS13.read(&sub))
    case .certificateRequest:
        payload = .certificateRequest(try CertificateRequestTLS13.read(&sub))
    case .certificateVerify:
        payload = .certificateVerify(try DigitallySigned.read(&sub))
    case .finished:
        payload = .finished(Array(sub.rest()))
    case .newSessionTicket:
        payload = .newSessionTicket(try NewSessionTicketTLS13.read(&sub))
    case .keyUpdate:
        payload = .keyUpdate(try sub.u8("KeyUpdateRequest"))
    case .messageHash:
        throw .unexpectedMessage("MessageHash")
    case .helloRetryRequest:
        throw .unexpectedMessage("HelloRetryRequest")
    case .helloRequest where sub.left == 0:
        payload = .other(type)
    case .serverHelloDone, .endOfEarlyData:
        try sub.expectEmpty(type == .serverHelloDone ? "ServerHelloDone" : "EndOfEarlyData")
        payload = .other(type)
    default:
        _ = sub.rest()
        payload = .other(type)
    }
    try sub.expectEmpty("HandshakeMessagePayload")
    return payload
}

/// Wraps a handshake body in its four-byte header.
func handshakeMessage(_ type: HandshakeType, _ body: [UInt8]) -> [UInt8] {
    var w = Writer()
    w.u8(type.rawValue)
    w.u24(body.count)
    w.append(body)
    return w.bytes
}
