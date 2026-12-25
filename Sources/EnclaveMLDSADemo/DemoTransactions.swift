import AlgorandAlgod
import AlgorandProtocol
import CryptoKit
import Foundation

struct PreparedTransaction {
    let transaction: Transaction
    let signedTransaction: SignedTransaction
    let encoded: [UInt8]
    let signatures: [Data]
}

func makePayment(
    sender: Address,
    receiver: Address,
    amount: UInt64,
    fee: UInt64,
    params: TransactionParametersResponse,
    note: String
) throws -> Transaction {
    let firstValid = params.lastRound
    return Transaction(
        header: TransactionHeader(
            fee: fee,
            firstValid: firstValid,
            genesisID: params.genesisID,
            genesisHash: try Sha512_256Digest(params.genesisHash.bytes),
            lastValid: firstValid + 1_000,
            note: Bytes(Array(note.utf8)),
            sender: sender
        ),
        fields: .payment(PaymentTxnFields(amount: amount, receiver: receiver))
    )
}

func requireSpendable(
    _ account: Account,
    amount: UInt64,
    fee: UInt64,
    label: String
) throws {
    let required = amount + fee
    let available = account.amountWithoutPendingRewards
    guard available >= account.minBalance, available - account.minBalance >= required else {
        throw DemoError(
            "\(label) has insufficient spendable balance: \(available) microAlgos, " +
            "minimum balance \(account.minBalance), required beyond minimum \(required)"
        )
    }
}

func signNative(
    transaction: Transaction,
    handle: SecureEnclave.MLDSA65.PrivateKey,
    publicKeyBytes: [UInt8],
    salt: UInt8
) throws -> PreparedTransaction {
    let payload = transaction.signingBytes()
    let signature = try handle.signature(for: Data(payload))
    guard handle.publicKey.isValidSignature(signature, for: Data(payload)) else {
        throw DemoError("Secure Enclave produced an invalid native signature")
    }

    let saltedSignature = SaltedKeySignature(
        publicKey: Bytes(publicKeyBytes),
        scheme: Bytes(SigScheme.mlDsa65.bytes),
        signature: Bytes([UInt8](signature)),
        salt: UInt64(salt)
    )
    guard try saltedSignature.address() == transaction.header.sender else {
        throw DemoError("Native signature address does not match the transaction sender")
    }

    let signed = SignedTransaction(
        signature: .saltedKeySig(saltedSignature),
        transaction: transaction
    )
    return PreparedTransaction(
        transaction: transaction,
        signedTransaction: signed,
        encoded: try encodedRoundTrip(signed),
        signatures: [signature]
    )
}

func signTwoKey(
    transaction: Transaction,
    program: [UInt8],
    handle1: SecureEnclave.MLDSA65.PrivateKey,
    handle2: SecureEnclave.MLDSA65.PrivateKey
) throws -> PreparedTransaction {
    // TEAL's txn TxID is the raw 32-byte digest, not its base32 display string.
    let data = Data(transaction.id().bytes)
    let signature1 = try handle1.signature(for: data)
    let signature2 = try handle2.signature(for: data)
    guard handle1.publicKey.isValidSignature(signature1, for: data),
          handle2.publicKey.isValidSignature(signature2, for: data) else {
        throw DemoError("Secure Enclave produced an invalid two-key signature")
    }

    let lsig = TwoKeyLsig.logicSignature(
        program: program,
        signature1: signature1,
        signature2: signature2
    )
    guard lsig.programAddress() == transaction.header.sender else {
        throw DemoError("LogicSig program address does not match the transaction sender")
    }

    let signed = SignedTransaction(signature: .lsig(lsig), transaction: transaction)
    return PreparedTransaction(
        transaction: transaction,
        signedTransaction: signed,
        encoded: try encodedRoundTrip(signed),
        signatures: [signature1, signature2]
    )
}

private func encodedRoundTrip(_ signed: SignedTransaction) throws -> [UInt8] {
    let encoded = signed.encode(format: .msgpack)
    let decoded = try SignedTransaction.decode(encoded, format: .msgpack)
    guard decoded == signed else {
        throw DemoError("Signed transaction did not survive msgpack round-trip")
    }
    return encoded
}

func simulate(
    _ client: AlgodClient,
    prepared: PreparedTransaction
) async throws -> SimulateResponse {
    let simulation = try await client.simulateTransaction(
        request: SimulateRequest(
            txnGroups: [SimulateRequestTransactionGroup(txns: [prepared.signedTransaction])]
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
    return simulation
}

func submit(
    _ client: AlgodClient,
    prepared: PreparedTransaction
) async throws {
    let txid = prepared.transaction.id()
    let submission = try await client.rawTransaction(rawtxn: prepared.encoded)
    guard submission.txId == txid.description else {
        throw DemoError("Algod returned transaction ID \(submission.txId), expected \(txid)")
    }
}

func waitForConfirmation(
    _ client: AlgodClient,
    txid: TransactionId
) async throws -> UInt64? {
    for attempt in 0..<30 {
        let pending = try await client.pendingTransactionInformation(txid: txid)
        if !pending.poolError.isEmpty {
            throw DemoError("FNet rejected the transaction: \(pending.poolError)")
        }
        if let round = pending.confirmedRound {
            return round
        }
        if attempt < 29 {
            try await Task.sleep(nanoseconds: 1_000_000_000)
        }
    }
    return nil
}

func accountIfExists(
    _ client: AlgodClient,
    address: Address
) async throws -> Account? {
    do {
        return try await client.accountInformation(address: address)
    } catch ClientError.api(let error) where error.status == 404 {
        return nil
    }
}
