import AlgorandAlgod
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

private func runDemo() async throws {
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

    let client = AlgodClient(baseURL: "https://fnet-api.4160.nodely.dev")
    let params = try await client.transactionParams()
    let account = try await client.accountInformation(address: sender)

    if let authAddr = account.authAddr, authAddr != sender {
        throw DemoError("Account is rekeyed to \(authAddr), so this key cannot authorize it")
    }

    let amount: UInt64 = 5_000
    // FNet meters PQ signature usage; this transaction needs about 1.728 base fees.
    // Simulation verifies the conservative 2x budget before anything is broadcast.
    let fee = max(params.minFee * 2, params.fee)
    let required = amount + fee
    let available = account.amountWithoutPendingRewards
    guard available >= account.minBalance, available - account.minBalance >= required else {
        throw DemoError(
            "Insufficient spendable balance: \(available) microAlgos, " +
            "minimum balance \(account.minBalance), required beyond minimum \(required)"
        )
    }

    let receiver = sender
    let firstValid = params.lastRound
    let transaction = Transaction(
        header: TransactionHeader(
            fee: fee,
            firstValid: firstValid,
            genesisID: params.genesisID,
            genesisHash: try Sha512_256Digest(params.genesisHash.bytes),
            lastValid: firstValid + 1_000,
            note: Bytes(Array("Secure Enclave ML-DSA-65".utf8)),
            sender: sender
        ),
        fields: .payment(
            PaymentTxnFields(
                amount: amount,
                receiver: receiver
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

    let simulation = try await client.simulateTransaction(
        request: SimulateRequest(
            txnGroups: [SimulateRequestTransactionGroup(txns: [signedTransaction])]
        )
    )
    guard simulation.txnGroups.count == 1 else {
        throw DemoError("FNet returned \(simulation.txnGroups.count) simulation groups instead of one")
    }
    let group = simulation.txnGroups[0]
    if let failure = group.failureMessage {
        throw DemoError("FNet simulation failed: \(failure)")
    }
    guard group.failedAt.isEmpty else {
        throw DemoError("FNet simulation failed at transaction path \(group.failedAt)")
    }
    for result in group.txnResults where !result.txnResult.poolError.isEmpty {
        throw DemoError("FNet simulation pool error: \(result.txnResult.poolError)")
    }

    let submission = try await client.rawTransaction(rawtxn: encoded)
    let txid = transaction.id()
    guard submission.txId == txid.description else {
        throw DemoError("Algod returned transaction ID \(submission.txId), expected \(txid)")
    }

    var confirmedRound: UInt64?
    for attempt in 0..<30 {
        let pending = try await client.pendingTransactionInformation(txid: txid)
        if !pending.poolError.isEmpty {
            throw DemoError("FNet rejected the transaction: \(pending.poolError)")
        }
        if let round = pending.confirmedRound {
            confirmedRound = round
            break
        }
        if attempt < 29 {
            try await Task.sleep(nanoseconds: 1_000_000_000)
        }
    }

    print("Scheme: \(SigScheme.mlDsa65) (ML-DSA-65)")
    print("Key: \(created ? "created and saved" : "reused") (Keychain, userPresence)")
    print("Address: \(sender)")
    print("Balance before: \(available) microAlgos")
    print("Receiver: \(receiver)")
    print("Amount: \(amount) microAlgos")
    print("Fee: \(fee) microAlgos")
    print("Genesis ID: \(params.genesisID)")
    print("Valid rounds: \(firstValid)...\(transaction.header.lastValid)")
    print("Salt: \(salt)")
    print("Transaction ID: \(txid)")
    print("Signature size: \(signature.count) bytes")
    print("Signature verified: \(verified)")
    print("Simulation: succeeded at round \(simulation.lastRound)")
    print("Algod submission: accepted")
    if let confirmedRound {
        print("Confirmed round: \(confirmedRound)")
    } else {
        print("Confirmation: still pending after 30 seconds")
    }
    print("Signed transaction size: \(encoded.count) bytes")
}

do {
    try await runDemo()
} catch {
    FileHandle.standardError.write(Data("Error: \(error)\n".utf8))
    exit(1)
}
