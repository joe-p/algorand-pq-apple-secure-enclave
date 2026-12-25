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
    note: String,
    closeRemainderTo: Address? = nil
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
        fields: .payment(
            PaymentTxnFields(
                amount: amount,
                closeRemainderTo: closeRemainderTo,
                receiver: receiver
            )
        )
    )
}

func spendableBalance(of account: Account) -> UInt64 {
    account.amountWithoutPendingRewards >= account.minBalance
        ? account.amountWithoutPendingRewards - account.minBalance
        : 0
}

func hasSpendableBalance(_ account: Account, amount: UInt64, fee: UInt64) -> Bool {
    spendableBalance(of: account) >= amount + fee
}

func waitForSpendableBalance(
    _ client: AlgodClient,
    address: Address,
    amount: UInt64,
    fee: UInt64,
    label: String,
    dispenserURL: String,
    log: (String) -> Void,
    pollIntervalSeconds: UInt64 = 5
) async throws -> Account {
    let required = amount + fee

    func fetchAccount() async throws -> Account? {
        let account = try await accountIfExists(client, address: address)
        if let authAddr = account?.authAddr, authAddr != address {
            throw DemoError("\(label) is rekeyed to \(authAddr)")
        }
        return account
    }

    var account = try await fetchAccount()
    if let account, hasSpendableBalance(account, amount: amount, fee: fee) {
        return account
    }

    let available = account.map(spendableBalance) ?? 0
    log(
        "\(label) \(address) has \(available) spendable microAlgos; " +
        "requires \(required) to cover \(amount) + \(fee) fee"
    )
    log("Fund the account at \(dispenserURL); waiting for it to be funded...")

    while true {
        try await Task.sleep(nanoseconds: pollIntervalSeconds * 1_000_000_000)
        account = try await fetchAccount()
        if let account, hasSpendableBalance(account, amount: amount, fee: fee) {
            log("\(label) funded: \(spendableBalance(of: account)) spendable microAlgos")
            return account
        }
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

func signHybrid(
    transaction: Transaction,
    program: [UInt8],
    threshold: Int,
    eccHandles: [SecureEnclave.P256.Signing.PrivateKey],
    mlHandles: [SecureEnclave.MLDSA65.PrivateKey],
    eccPublicKeys: [Data],
    mlPublicKeys: [Data],
    eccSignerIndices: [Int],
    mlSignerIndices: [Int]
) throws -> PreparedTransaction {
    let keyCount = eccPublicKeys.count
    guard threshold > 0, threshold <= HybridLsig.maxThreshold,
          eccHandles.count == keyCount,
          mlHandles.count == keyCount,
          mlPublicKeys.count == keyCount,
          validSignerIndices(eccSignerIndices, keyCount: keyCount, threshold: threshold),
          validSignerIndices(mlSignerIndices, keyCount: keyCount, threshold: threshold) else {
        throw DemoError(
            "Expected \(keyCount) keys per family and \(threshold) distinct signers per family"
        )
    }

    let data = Data(transaction.id().bytes)
    var eccSignatures = [Data]()
    for index in eccSignerIndices {
        // Apple hashes Data with SHA-256; TEAL performs the same hash before verification.
        let signature = try eccHandles[index].signature(for: data)
        let normalized = try P256Signature.normalizedRawRepresentation(of: signature)
        let reconstructed = try P256.Signing.ECDSASignature(rawRepresentation: normalized)
        guard eccHandles[index].publicKey.isValidSignature(reconstructed, for: data) else {
            throw DemoError("Secure Enclave produced an invalid P-256 signature")
        }
        eccSignatures.append(normalized)
    }

    var mlSignatures = [Data]()
    for index in mlSignerIndices {
        // ML-DSA signs the raw transaction ID directly, matching txn TxID in TEAL.
        let signature = try mlHandles[index].signature(for: data)
        guard mlHandles[index].publicKey.isValidSignature(signature, for: data) else {
            throw DemoError("Secure Enclave produced an invalid ML-DSA signature")
        }
        mlSignatures.append(signature)
    }

    let lsig = try HybridLsig.logicSignature(
        program: program,
        threshold: threshold,
        eccPublicKeys: eccSignerIndices.map { eccPublicKeys[$0] },
        eccSignatures: eccSignatures,
        mlPublicKeys: mlSignerIndices.map { mlPublicKeys[$0] },
        mlSignatures: mlSignatures
    )
    guard lsig.programAddress() == transaction.header.sender else {
        throw DemoError("LogicSig program address does not match the transaction sender")
    }

    let signed = SignedTransaction(signature: .lsig(lsig), transaction: transaction)
    return PreparedTransaction(
        transaction: transaction,
        signedTransaction: signed,
        encoded: try encodedRoundTrip(signed),
        signatures: eccSignatures + mlSignatures
    )
}

private func validSignerIndices(_ indices: [Int], keyCount: Int, threshold: Int) -> Bool {
    indices.count == threshold
        && Set(indices).count == threshold
        && indices.allSatisfy({ (0..<keyCount).contains($0) })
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

func simulateGroup(
    _ client: AlgodClient,
    prepared: [PreparedTransaction]
) async throws -> SimulateResponse {
    guard !prepared.isEmpty else {
        throw DemoError("Cannot simulate an empty transaction group")
    }
    let simulation = try await client.simulateTransaction(
        request: SimulateRequest(
            txnGroups: [
                SimulateRequestTransactionGroup(
                    txns: prepared.map { $0.signedTransaction }
                ),
            ]
        )
    )
    guard simulation.txnGroups.count == 1 else {
        throw DemoError("FNet returned \(simulation.txnGroups.count) simulation groups instead of one")
    }
    let group = simulation.txnGroups[0]
    if let failure = group.failureMessage {
        throw DemoError("FNet group simulation failed: \(failure)")
    }
    guard group.failedAt.isEmpty else {
        throw DemoError("FNet group simulation failed at transaction path \(group.failedAt)")
    }
    for result in group.txnResults where !result.txnResult.poolError.isEmpty {
        throw DemoError("FNet group simulation pool error: \(result.txnResult.poolError)")
    }
    return simulation
}

func submitGroup(
    _ client: AlgodClient,
    prepared: [PreparedTransaction]
) async throws {
    guard !prepared.isEmpty else {
        throw DemoError("Cannot submit an empty transaction group")
    }
    // Algod expects a group as consecutive msgpack signed transactions.
    let encoded = prepared.flatMap { $0.encoded }
    let submission = try await client.rawTransaction(rawtxn: encoded)
    let txids = Set(prepared.map { $0.transaction.id().description })
    guard txids.contains(submission.txId) else {
        throw DemoError("Algod returned transaction ID \(submission.txId), which is not in the group")
    }
}

func waitForGroupConfirmation(
    _ client: AlgodClient,
    txids: [TransactionId]
) async throws -> [UInt64?] {
    guard !txids.isEmpty else {
        return []
    }
    var rounds = [UInt64?](repeating: nil, count: txids.count)
    for attempt in 0..<30 {
        var allConfirmed = true
        for index in txids.indices where rounds[index] == nil {
            let pending = try await client.pendingTransactionInformation(txid: txids[index])
            if !pending.poolError.isEmpty {
                throw DemoError("FNet rejected transaction \(txids[index]): \(pending.poolError)")
            }
            if let round = pending.confirmedRound {
                rounds[index] = round
            } else {
                allConfirmed = false
            }
        }
        if allConfirmed {
            return rounds
        }
        if attempt < 29 {
            try await Task.sleep(nanoseconds: 1_000_000_000)
        }
    }
    return rounds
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
