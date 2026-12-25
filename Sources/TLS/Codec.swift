// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Copyright (c) 2026 The bare-swift Project Authors.

/// Reads TLS wire encodings from a byte slice. The crate's `codec::Reader`.
struct Reader {
    private(set) var bytes: ArraySlice<UInt8>

    init(_ bytes: ArraySlice<UInt8>) {
        self.bytes = bytes
    }

    init(_ bytes: [UInt8]) {
        self.bytes = bytes[...]
    }

    var anyLeft: Bool { !bytes.isEmpty }
    var left: Int { bytes.count }

    func expectEmpty(_ name: String) throws(InvalidMessage) {
        if anyLeft { throw .trailingData(name) }
    }

    mutating func take(_ count: Int) -> ArraySlice<UInt8>? {
        guard count >= 0, bytes.count >= count else { return nil }
        let out = bytes.prefix(count)
        bytes = bytes.dropFirst(count)
        return out
    }

    mutating func rest() -> ArraySlice<UInt8> {
        defer { bytes = bytes[bytes.endIndex...] }
        return bytes
    }

    mutating func sub(_ count: Int) throws(InvalidMessage) -> Reader {
        guard let part = take(count) else { throw .messageTooShort }
        return Reader(part)
    }

    mutating func u8(_ name: String = "u8") throws(InvalidMessage) -> UInt8 {
        guard let b = bytes.first else { throw .missingData(name) }
        bytes = bytes.dropFirst()
        return b
    }

    mutating func u16(_ name: String = "u16") throws(InvalidMessage) -> UInt16 {
        guard let b = take(2) else { throw .missingData(name) }
        return UInt16(b[b.startIndex]) << 8 | UInt16(b[b.startIndex + 1])
    }

    mutating func u24(_ name: String = "u24") throws(InvalidMessage) -> Int {
        guard let b = take(3) else { throw .missingData(name) }
        let i = b.startIndex
        return Int(b[i]) << 16 | Int(b[i + 1]) << 8 | Int(b[i + 2])
    }

    mutating func u32(_ name: String = "u32") throws(InvalidMessage) -> UInt32 {
        guard let b = take(4) else { throw .missingData(name) }
        var v: UInt32 = 0
        for x in b { v = v << 8 | UInt32(x) }
        return v
    }

    /// Reads a length then that many bytes, as a sub-reader.
    mutating func lengthPrefixed(_ length: ListLength) throws(InvalidMessage) -> Reader {
        let count = try length.read(&self)
        return try sub(count)
    }

    /// Reads a length-prefixed opaque vector, as `PayloadU8`/`PayloadU16`/`PayloadU24` do.
    mutating func payload(_ length: ListLength) throws(InvalidMessage) -> [UInt8] {
        var sub = try lengthPrefixed(length)
        return Array(sub.rest())
    }
}

/// How a vector's length is encoded, and what to do about empty or
/// oversized vectors. The crate's `ListLength`.
enum ListLength {
    case u8
    case nonZeroU8(empty: InvalidMessage)
    case u16
    case nonZeroU16(empty: InvalidMessage)
    case u24(max: Int, error: InvalidMessage)

    func read(_ r: inout Reader) throws(InvalidMessage) -> Int {
        switch self {
        case .u8:
            return Int(try r.u8())
        case .nonZeroU8(let empty):
            let n = Int(try r.u8())
            if n == 0 { throw empty }
            return n
        case .u16:
            return Int(try r.u16())
        case .nonZeroU16(let empty):
            let n = Int(try r.u16())
            if n == 0 { throw empty }
            return n
        case .u24(let max, let error):
            let n = try r.u24()
            if n > max { throw error }
            return n
        }
    }

    var size: Int {
        switch self {
        case .u8, .nonZeroU8: return 1
        case .u16, .nonZeroU16: return 2
        case .u24: return 3
        }
    }
}

/// Appends TLS wire encodings to a byte array.
struct Writer {
    var bytes: [UInt8] = []

    init() {}

    mutating func u8(_ v: UInt8) { bytes.append(v) }

    mutating func u16(_ v: UInt16) {
        bytes.append(UInt8(v >> 8))
        bytes.append(UInt8(truncatingIfNeeded: v))
    }

    mutating func u24(_ v: Int) {
        bytes.append(UInt8(truncatingIfNeeded: v >> 16))
        bytes.append(UInt8(truncatingIfNeeded: v >> 8))
        bytes.append(UInt8(truncatingIfNeeded: v))
    }

    mutating func u32(_ v: UInt32) {
        for shift in stride(from: 24, through: 0, by: -8) { bytes.append(UInt8(truncatingIfNeeded: v >> UInt32(shift))) }
    }

    mutating func append(_ b: some Sequence<UInt8>) { bytes.append(contentsOf: b) }

    /// Writes a length prefix, then whatever `body` writes, then fills in the
    /// length. The crate's `LengthPrefixedBuffer`.
    mutating func lengthPrefixed(_ length: ListLength, _ body: (inout Writer) -> Void) {
        let offset = bytes.count
        bytes.append(contentsOf: repeatElement(0xff, count: length.size))
        body(&self)
        let n = bytes.count - offset - length.size
        switch length.size {
        case 1:
            bytes[offset] = UInt8(truncatingIfNeeded: n)
        case 2:
            bytes[offset] = UInt8(truncatingIfNeeded: n >> 8)
            bytes[offset + 1] = UInt8(truncatingIfNeeded: n)
        default:
            bytes[offset] = UInt8(truncatingIfNeeded: n >> 16)
            bytes[offset + 1] = UInt8(truncatingIfNeeded: n >> 8)
            bytes[offset + 2] = UInt8(truncatingIfNeeded: n)
        }
    }

    mutating func payload(_ length: ListLength, _ data: some Collection<UInt8>) {
        lengthPrefixed(length) { $0.append(data) }
    }
}
