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

private func logEvent(_ message: String) {
    print(message)
    _ = fflush(stdout)
}

private func runDemo() async throws {
    guard SecureEnclave.isAvailable else {
        throw DemoError("Secure Enclave is not available on this Mac")
    }
    logEvent("Secure Enclave: available")
    logEvent("Loading or creating the Keychain key...")

    let (handle, created) = try EnclaveKeyStore.loadOrCreate()
    let publicKey = handle.publicKey
    let publicKeyBytes = [UInt8](publicKey.rawRepresentation)
    let (salt, sender) = try canonicalAddressSalt(
        scheme: .mlDsa65,
        publicKey: publicKeyBytes
    )
    logEvent("Scheme: \(SigScheme.mlDsa65) (ML-DSA-65)")
    logEvent("Key: \(created ? "created and saved" : "reused") (Keychain, userPresence)")
    logEvent("Address: \(sender)")
    logEvent("Salt: \(salt)")

    let client = AlgodClient(baseURL: "https://fnet-api.4160.nodely.dev")
    logEvent("Algod: https://fnet-api.4160.nodely.dev")
    let params = try await client.transactionParams()
    logEvent("Genesis ID: \(params.genesisID)")
    logEvent("Consensus version: \(params.consensusVersion)")
    logEvent("Last round: \(params.lastRound)")
    logEvent("Suggested fee: \(params.fee) microAlgos/byte; minimum: \(params.minFee) microAlgos")
    logEvent("Fetching account information...")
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
    logEvent("Balance before: \(available) microAlgos")
    logEvent("Minimum balance: \(account.minBalance) microAlgos")

    let receiver = sender
    let firstValid = params.lastRound
    logEvent("Receiver: \(receiver)")
    logEvent("Amount: \(amount) microAlgos")
    logEvent("Fee: \(fee) microAlgos")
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

    logEvent("Valid rounds: \(firstValid)...\(transaction.header.lastValid)")
    let txid = transaction.id()
    logEvent("Transaction ID: \(txid)")

    let payload = transaction.signingBytes()
    logEvent("Signing transaction (authentication may be required)...")
    let signature = try handle.signature(for: Data(payload))
    let verified = publicKey.isValidSignature(signature, for: Data(payload))
    guard verified else {
        throw DemoError("Secure Enclave produced an invalid signature")
    }
    logEvent("Signature size: \(signature.count) bytes")
    logEvent("Signature verified: \(verified)")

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
    logEvent("Signed transaction round-trip: true")
    logEvent("Signed transaction size: \(encoded.count) bytes")
    logEvent("Simulating on FNet...")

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
    logEvent("Simulation: succeeded at round \(simulation.lastRound)")
    logEvent("Broadcasting signed transaction...")

    let submission = try await client.rawTransaction(rawtxn: encoded)
    guard submission.txId == txid.description else {
        throw DemoError("Algod returned transaction ID \(submission.txId), expected \(txid)")
    }
    logEvent("Algod submission: accepted")
    logEvent("Waiting up to 30 seconds for confirmation...")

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

    if let confirmedRound {
        logEvent("Confirmed round: \(confirmedRound)")
    } else {
        logEvent("Confirmation: still pending after 30 seconds")
    }
}

do {
    try await runDemo()
} catch {
    FileHandle.standardError.write(Data("Error: \(error)\n".utf8))
    exit(1)
}
