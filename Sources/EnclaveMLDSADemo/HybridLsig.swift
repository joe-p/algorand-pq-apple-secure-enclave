import AlgorandProtocol
import CryptoKit
import Foundation

enum HybridLsig {
    static let defaultKeyCount = 3
    static let defaultThreshold = 2
    // Three ML-DSA-65 signers exceed the 16,000-byte LogicSig argument limit:
    // 3 * (4 * 32 + 1952 + 3309) = 16,167 bytes.
    static let maxThreshold = 2
    static let eccPublicKeySize = 64
    static let eccSignatureSize = 64
    static let mlPublicKeySize = 1952
    static let mlSignatureSize = 3309

    static func commitments(
        eccPublicKeys: [Data],
        mlPublicKeys: [Data]
    ) throws -> (ecc: [Data], ml: [Data]) {
        let keyCount = eccPublicKeys.count
        guard keyCount > 0, mlPublicKeys.count == keyCount else {
            throw DemoError("Equal non-zero numbers of ECC and ML-DSA public keys are required")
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
        threshold: Int,
        nonce: UInt64
    ) throws -> String {
        let keyCount = eccCommitments.count
        guard keyCount > 0, mlCommitments.count == keyCount else {
            throw DemoError("Expected equal non-zero numbers of ECC and ML-DSA commitments")
        }
        guard threshold > 0, threshold <= keyCount else {
            throw DemoError("Threshold must be between 1 and \(keyCount)")
        }
        guard threshold <= maxThreshold else {
            throw DemoError(
                "Threshold \(threshold) exceeds the maximum supported \(maxThreshold) " +
                "ML-DSA-65 signers per LogicSig"
            )
        }
        guard 2 * threshold <= 255 else {
            throw DemoError("Threshold exceeds available TEAL scratch slots")
        }
        guard 6 * threshold <= 256 else {
            throw DemoError("Threshold exceeds the maximum number of LogicSig arguments")
        }
        guard (eccCommitments + mlCommitments).allSatisfy({ $0.count == 32 }) else {
            throw DemoError("Expected 32-byte ECC and ML-DSA commitments")
        }

        let mlArgBase = 4 * threshold

        var lines = [
            "#pragma version 14",
            "// Args 0...\(4 * threshold - 1): ECC signer X, Y, R, S for each of \(threshold) signers.",
            "// Args \(mlArgBase)...\(6 * threshold - 1): ML-DSA pubkey/signature for each of \(threshold) signers.",
            "byte \"Hybrid\(threshold)Of\(keyCount)MLDSALsig/\(nonce)\"",
            "pop",
        ]

        for signer in 0..<threshold {
            let base = 4 * signer
            lines.append(contentsOf: [
                "arg \(base)", "arg \(base + 1)", "concat", "sha256", "store \(signer)",
            ])
        }
        for signer in 0..<threshold {
            lines.append(contentsOf: [
                "arg \(mlArgBase + 2 * signer)", "sha256", "store \(threshold + signer)",
            ])
        }

        var conditionCount = 0
        func appendCondition(_ condition: [String]) {
            lines.append(contentsOf: condition)
            if conditionCount > 0 {
                lines.append("&&")
            }
            conditionCount += 1
        }

        func membership(slot: Int, commitments: [Data]) -> [String] {
            var condition = ["load \(slot)", "byte base64 \(commitments[0].base64EncodedString())", "=="]
            for commitment in commitments.dropFirst() {
                condition.append(contentsOf: [
                    "load \(slot)",
                    "byte base64 \(commitment.base64EncodedString())",
                    "==",
                    "||",
                ])
            }
            return condition
        }

        for signer in 0..<threshold {
            appendCondition(membership(slot: signer, commitments: eccCommitments))
        }
        for signer in 0..<threshold {
            appendCondition(membership(slot: threshold + signer, commitments: mlCommitments))
        }

        // Every signer selected at runtime must be distinct within its family.
        for i in 0..<threshold {
            for j in (i + 1)..<threshold {
                appendCondition(["load \(i)", "load \(j)", "!="])
            }
        }
        for i in 0..<threshold {
            for j in (i + 1)..<threshold {
                appendCondition([
                    "load \(threshold + i)", "load \(threshold + j)", "!=",
                ])
            }
        }

        for signer in 0..<threshold {
            let base = 4 * signer
            // Apple signs Data with SHA-256; the AVM expects that digest directly.
            appendCondition([
                "txn TxID", "sha256",
                "arg \(base + 2)", "arg \(base + 3)", "arg \(base)", "arg \(base + 1)",
                "ecdsa_verify Secp256r1",
            ])
        }
        for signer in 0..<threshold {
            let pubkeyArg = mlArgBase + 2 * signer
            let signatureArg = pubkeyArg + 1
            // ML-DSA signs and verifies the raw transaction ID with empty context.
            appendCondition([
                "txn TxID", "arg \(signatureArg)", "arg \(pubkeyArg)",
                "byte \"\"", "mldsa_verify MLDSA65",
            ])
        }

        return lines.joined(separator: "\n")
    }

    static func logicSignature(
        program: [UInt8],
        threshold: Int,
        eccPublicKeys: [Data],
        eccSignatures: [Data],
        mlPublicKeys: [Data],
        mlSignatures: [Data]
    ) throws -> LogicSignature {
        guard threshold > 0, threshold <= maxThreshold else {
            throw DemoError(
                "Threshold must be between 1 and \(maxThreshold) ML-DSA-65 signers per LogicSig"
            )
        }
        guard eccPublicKeys.count == threshold, eccSignatures.count == threshold,
              mlPublicKeys.count == threshold, mlSignatures.count == threshold else {
            throw DemoError("Hybrid LogicSig requires \(threshold) signatures from each family")
        }
        guard eccPublicKeys.allSatisfy({ $0.count == eccPublicKeySize }),
              eccSignatures.allSatisfy({ $0.count == eccSignatureSize }),
              mlPublicKeys.allSatisfy({ $0.count == mlPublicKeySize }),
              mlSignatures.allSatisfy({ $0.count == mlSignatureSize }) else {
            throw DemoError("Unexpected hybrid public-key or signature size")
        }
        guard Set(eccPublicKeys).count == threshold, Set(mlPublicKeys).count == threshold else {
            throw DemoError("Signer public keys within each family must be different")
        }

        var args = [Bytes]()
        for index in 0..<threshold {
            let (x, y) = split(eccPublicKeys[index])
            let (r, s) = split(eccSignatures[index])
            args.append(contentsOf: [
                Bytes(Array(x)), Bytes(Array(y)), Bytes(Array(r)), Bytes(Array(s)),
            ])
        }
        for index in 0..<threshold {
            args.append(Bytes(Array(mlPublicKeys[index])))
            args.append(Bytes(Array(mlSignatures[index])))
        }
        return LogicSignature(args: args, logic: Bytes(program))
    }

    private static func split(_ value: Data) -> (Data, Data) {
        (value.prefix(32), value.suffix(32))
    }
}
