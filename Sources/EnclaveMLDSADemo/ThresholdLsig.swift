import AlgorandProtocol
import CryptoKit
import Foundation

enum ThresholdLsig {
    static let keyCount = 3
    static let publicKeySize = 1952
    static let signatureSize = 3309

    static func commitments(publicKeys: [Data]) throws -> [Data] {
        guard publicKeys.count == keyCount else {
            throw DemoError("Exactly \(keyCount) public keys are required")
        }
        guard publicKeys.allSatisfy({ $0.count == publicKeySize }) else {
            throw DemoError("Each ML-DSA-65 public key must be \(publicKeySize) bytes")
        }
        guard Set(publicKeys).count == keyCount else {
            throw DemoError("The three public keys must be different")
        }
        return publicKeys.map { Data(SHA256.hash(data: $0)) }
    }

    static func teal(commitments: [Data], nonce: UInt64) throws -> String {
        guard commitments.count == keyCount,
              commitments.allSatisfy({ $0.count == 32 }) else {
            throw DemoError("Expected three 32-byte public-key commitments")
        }
        return """
        #pragma version 14
        // Vary the program hash until the escrow is off the Ed25519 curve.
        byte "TwoOfThreeMLDSALsig/\(nonce)"
        pop
        // Args: 0 = pubkey A, 1 = pubkey B, 2 = signature A, 3 = signature B.
        // Each supplied pubkey must match one of the three committed hashes.
        arg 0
        sha256
        store 0
        arg 1
        sha256
        store 1
        load 0
        byte base64 \(commitments[0].base64EncodedString())
        ==
        load 0
        byte base64 \(commitments[1].base64EncodedString())
        ==
        ||
        load 0
        byte base64 \(commitments[2].base64EncodedString())
        ==
        ||
        load 1
        byte base64 \(commitments[0].base64EncodedString())
        ==
        load 1
        byte base64 \(commitments[1].base64EncodedString())
        ==
        ||
        load 1
        byte base64 \(commitments[2].base64EncodedString())
        ==
        ||
        &&
        // The two signatures must come from different committed keys.
        load 0
        load 1
        !=
        &&
        txn TxID
        arg 2
        arg 0
        byte ""
        mldsa_verify MLDSA65
        txn TxID
        arg 3
        arg 1
        byte ""
        mldsa_verify MLDSA65
        &&
        &&
        """
    }

    static func logicSignature(
        program: [UInt8],
        publicKeys: [Data],
        signatures: [Data]
    ) throws -> LogicSignature {
        guard publicKeys.count == 2, signatures.count == 2 else {
            throw DemoError("A 2-of-3 LogicSig needs two public keys and two signatures")
        }
        guard publicKeys.allSatisfy({ $0.count == publicKeySize }) else {
            throw DemoError("Each ML-DSA-65 public key must be \(publicKeySize) bytes")
        }
        guard Set(publicKeys).count == 2 else {
            throw DemoError("The two signer public keys must be different")
        }
        guard signatures.allSatisfy({ $0.count == signatureSize }) else {
            throw DemoError("Each ML-DSA-65 signature must be \(signatureSize) bytes")
        }

        let args = (publicKeys + signatures).map { Bytes([UInt8]($0)) }
        return LogicSignature(args: args, logic: Bytes(program))
    }
}
