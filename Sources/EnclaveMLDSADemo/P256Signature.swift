import CryptoKit
import Foundation

enum P256Signature {
    // SEC 2, P-256 group order and floor(order / 2), big-endian.
    private static let order = Data([
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
        0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ])
    private static let halfOrder = Data([
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
        0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42,
        0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
    ])

    static func normalizedRawRepresentation(
        of signature: P256.Signing.ECDSASignature
    ) throws -> Data {
        let raw = signature.rawRepresentation
        guard raw.count == 64 else {
            throw DemoError("A P-256 signature must be 64 bytes")
        }
        let r = raw.prefix(32)
        let s = raw.suffix(32)
        guard compareBigEndian(s, halfOrder) > 0 else {
            return raw
        }

        // ECDSA is malleable: (r, s) and (r, n - s) are both valid.
        // The AVM accepts only the lower-S representative.
        var normalized = Data(r)
        normalized.append(try subtractBigEndian(order, s))
        return normalized
    }

    private static func compareBigEndian(_ lhs: Data, _ rhs: Data) -> Int {
        let a = Array(lhs)
        let b = Array(rhs)
        guard a.count == b.count else {
            return a.count < b.count ? -1 : 1
        }
        for (x, y) in zip(a, b) where x != y {
            return x < y ? -1 : 1
        }
        return 0
    }

    private static func subtractBigEndian(_ lhs: Data, _ rhs: Data) throws -> Data {
        guard compareBigEndian(lhs, rhs) >= 0 else {
            throw DemoError("Invalid P-256 lower-S subtraction")
        }
        let a = Array(lhs)
        let b = Array(rhs)
        var result = [UInt8](repeating: 0, count: a.count)
        var borrow = 0
        for index in a.indices.reversed() {
            let subtrahend = Int(b[index]) + borrow
            let value = Int(a[index])
            if value >= subtrahend {
                result[index] = UInt8(value - subtrahend)
                borrow = 0
            } else {
                result[index] = UInt8(value + 256 - subtrahend)
                borrow = 1
            }
        }
        return Data(result)
    }
}
