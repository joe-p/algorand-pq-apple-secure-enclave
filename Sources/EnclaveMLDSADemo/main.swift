import AlgorandProtocol
import CryptoKit
import Darwin
import Foundation

struct DemoError: Error, CustomStringConvertible {
    let description: String

    init(_ description: String) {
        self.description = description
    }
}

private func runDemo() throws {
    guard SecureEnclave.isAvailable else {
        throw DemoError("Secure Enclave is not available on this Mac")
    }

    let (handle, created) = try EnclaveKeyStore.loadOrCreate()
    let publicKey = handle.publicKey
    let publicKeyBytes = [UInt8](publicKey.rawRepresentation)
    let (salt, sender) = try canonicalAddressSalt(
        scheme: .mlDsa65,
        publicKey: publicKeyBytes
    )

    let transaction = Transaction(
        header: TransactionHeader(
            fee: 1_000,
            firstValid: 1,
            genesisID: "demo-v1",
            genesisHash: Sha512_256Digest.hash(Array("EnclaveMLDSADemo genesis".utf8)),
            lastValid: 1_000,
            note: Bytes(Array("Secure Enclave ML-DSA-65".utf8)),
            sender: sender
        ),
        fields: .payment(
            PaymentTxnFields(
                amount: 5_000,
                receiver: try Address(Sha512_256Digest.hash(Array("demo receiver".utf8)).bytes)
            ))
    )

    let payload = transaction.signingBytes()
    let signature = try handle.signature(for: Data(payload))
    let verified = publicKey.isValidSignature(signature, for: Data(payload))
    guard verified else {
        throw DemoError("Secure Enclave produced an invalid signature")
    }

    let saltedSignature = SaltedKeySignature(
        publicKey: Bytes(publicKeyBytes),
        scheme: Bytes(SigScheme.mlDsa65.bytes),
        signature: Bytes([UInt8](signature)),
        salt: UInt64(salt)
    )
    guard try saltedSignature.address() == sender else {
        throw DemoError("Salted signature address does not match the transaction sender")
    }

    let signedTransaction = SignedTransaction(
        signature: .saltedKeySig(saltedSignature),
        transaction: transaction
    )
    let encoded = signedTransaction.encode(format: .msgpack)
    let decoded = try SignedTransaction.decode(encoded, format: .msgpack)
    guard decoded == signedTransaction else {
        throw DemoError("Signed transaction did not survive msgpack round-trip")
    }

    print("Scheme: \(SigScheme.mlDsa65) (ML-DSA-65)")
    print("Key: \(created ? "created and saved" : "reused") (Keychain, userPresence)")
    print("Address: \(sender)")
    print("Salt: \(salt)")
    print("Transaction ID: \(transaction.id())")
    print("Signature size: \(signature.count) bytes")
    print("Signature verified: \(verified)")
    print("Signed transaction round-trip: true")
    print("Signed transaction msgpack (base64):")
    print(Data(encoded).base64EncodedString())
}

do {
    try runDemo()
} catch {
    FileHandle.standardError.write(Data("Error: \(error)\n".utf8))
    exit(1)
}
