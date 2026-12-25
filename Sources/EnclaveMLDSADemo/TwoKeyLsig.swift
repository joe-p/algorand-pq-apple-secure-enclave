import AlgorandProtocol
import Foundation

enum TwoKeyLsig {
    static func teal(publicKey1: Data, publicKey2: Data, nonce: UInt64) -> String {
        """
        #pragma version 14
        // Vary the program hash until the escrow is off the Ed25519 curve.
        byte "TwoKeyMLDSALsig/\(nonce)"
        pop
        // arg 0: signature 1 over the raw 32-byte txn TxID.
        txn TxID
        arg 0
        byte base64 \(publicKey1.base64EncodedString())
        byte ""
        mldsa_verify MLDSA65
        // arg 1: signature 2 over the same raw 32-byte txn TxID.
        txn TxID
        arg 1
        byte base64 \(publicKey2.base64EncodedString())
        byte ""
        mldsa_verify MLDSA65
        &&
        """
    }

    static func logicSignature(
        program: [UInt8],
        signature1: Data,
        signature2: Data
    ) -> LogicSignature {
        LogicSignature(
            args: [
                Bytes([UInt8](signature1)),
                Bytes([UInt8](signature2)),
            ],
            logic: Bytes(program)
        )
    }
}
