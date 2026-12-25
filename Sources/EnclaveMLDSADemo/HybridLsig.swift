import AlgorandProtocol
import CryptoKit
import Foundation

enum HybridLsig {
    static let keyCount = 3
    static let eccPublicKeySize = 64
    static let eccSignatureSize = 64
    static let mlPublicKeySize = 1952
    static let mlSignatureSize = 3309

    static func commitments(
        eccPublicKeys: [Data],
        mlPublicKeys: [Data]
    ) throws -> (ecc: [Data], ml: [Data]) {
        guard eccPublicKeys.count == keyCount, mlPublicKeys.count == keyCount else {
            throw DemoError("Exactly three ECC and three ML-DSA public keys are required")
        }
        guard eccPublicKeys.allSatisfy({ $0.count == eccPublicKeySize }),
              mlPublicKeys.allSatisfy({ $0.count == mlPublicKeySize }) else {
            throw DemoError("Unexpected ECC or ML-DSA public-key size")
        }
        guard Set(eccPublicKeys).count == keyCount,
              Set(mlPublicKeys).count == keyCount else {
            throw DemoError("Public keys within each family must be different")
        }
        return (
            eccPublicKeys.map { Data(SHA256.hash(data: $0)) },
            mlPublicKeys.map { Data(SHA256.hash(data: $0)) }
        )
    }

    static func teal(
        eccCommitments: [Data],
        mlCommitments: [Data],
        nonce: UInt64
    ) throws -> String {
        guard eccCommitments.count == keyCount, mlCommitments.count == keyCount,
              (eccCommitments + mlCommitments).allSatisfy({ $0.count == 32 }) else {
            throw DemoError("Expected three ECC and three ML-DSA 32-byte commitments")
        }

        var lines = [
            "#pragma version 14",
            "// Args 0...3: ECC signer A X, Y, R, S; args 4...7: signer B.",
            "// Args 8...11: ML-DSA signer A pubkey/signature, then signer B.",
            "byte \"HybridTwoOfThreeMLDSALsig/\(nonce)\"",
            "pop",
            "arg 0", "arg 1", "concat", "sha256", "store 0",
            "arg 4", "arg 5", "concat", "sha256", "store 1",
            "arg 8", "sha256", "store 2",
            "arg 10", "sha256", "store 3",
        ]

        func membership(slot: Int, commitments: [Data]) {
            lines.append(contentsOf: [
                "load \(slot)", "byte base64 \(commitments[0].base64EncodedString())", "==",
                "load \(slot)", "byte base64 \(commitments[1].base64EncodedString())", "==", "||",
                "load \(slot)", "byte base64 \(commitments[2].base64EncodedString())", "==", "||",
            ])
        }

        membership(slot: 0, commitments: eccCommitments)
        membership(slot: 1, commitments: eccCommitments)
        lines.append("&&")
        membership(slot: 2, commitments: mlCommitments)
        lines.append("&&")
        membership(slot: 3, commitments: mlCommitments)
        lines.append(contentsOf: [
            "&&",
            "load 0", "load 1", "!=", "&&",
            "load 2", "load 3", "!=", "&&",
            // Apple signs Data with SHA-256; the AVM expects that digest directly.
            "txn TxID", "sha256",
            "arg 2", "arg 3", "arg 0", "arg 1", "ecdsa_verify Secp256r1",
            "txn TxID", "sha256",
            "arg 6", "arg 7", "arg 4", "arg 5", "ecdsa_verify Secp256r1", "&&",
            // ML-DSA signs and verifies the raw transaction ID with empty context.
            "txn TxID", "arg 9", "arg 8", "byte \"\"", "mldsa_verify MLDSA65",
            "txn TxID", "arg 11", "arg 10", "byte \"\"", "mldsa_verify MLDSA65",
            "&&", "&&", "&&",
        ])
        return lines.joined(separator: "\n")
    }

    static func logicSignature(
        program: [UInt8],
        eccPublicKeys: [Data],
        eccSignatures: [Data],
        mlPublicKeys: [Data],
        mlSignatures: [Data]
    ) throws -> LogicSignature {
        guard eccPublicKeys.count == 2, eccSignatures.count == 2,
              mlPublicKeys.count == 2, mlSignatures.count == 2 else {
            throw DemoError("Hybrid LogicSig requires two signatures from each family")
        }
        guard eccPublicKeys.allSatisfy({ $0.count == eccPublicKeySize }),
              eccSignatures.allSatisfy({ $0.count == eccSignatureSize }),
              mlPublicKeys.allSatisfy({ $0.count == mlPublicKeySize }),
              mlSignatures.allSatisfy({ $0.count == mlSignatureSize }) else {
            throw DemoError("Unexpected hybrid public-key or signature size")
        }
        guard Set(eccPublicKeys).count == 2, Set(mlPublicKeys).count == 2 else {
            throw DemoError("Signer public keys within each family must be different")
        }

        var args = [Bytes]()
        for index in 0..<2 {
            let (x, y) = split(eccPublicKeys[index])
            let (r, s) = split(eccSignatures[index])
            args.append(contentsOf: [
                Bytes(Array(x)), Bytes(Array(y)), Bytes(Array(r)), Bytes(Array(s)),
            ])
        }
        for index in 0..<2 {
            args.append(Bytes(Array(mlPublicKeys[index])))
            args.append(Bytes(Array(mlSignatures[index])))
        }
        return LogicSignature(args: args, logic: Bytes(program))
    }

    private static func split(_ value: Data) -> (Data, Data) {
        (value.prefix(32), value.suffix(32))
    }
}
