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

    let context = try EnclaveKeyStore.makeAuthenticationContext()
    logEvent("Loading or creating three ML-DSA keys...")
    let (handle1, created1) = try EnclaveKeyStore.loadOrCreate(
        account: EnclaveKeyStore.primaryAccount,
        context: context
    )
    let (handle2, created2) = try EnclaveKeyStore.loadOrCreate(
        account: EnclaveKeyStore.secondaryAccount,
        context: context
    )
    let (handle3, created3) = try EnclaveKeyStore.loadOrCreate(
        account: EnclaveKeyStore.tertiaryAccount,
        context: context
    )
    let mlHandles = [handle1, handle2, handle3]
    let mlPublicKeys = mlHandles.map { $0.publicKey.rawRepresentation }

    logEvent("Loading or creating three P-256 keys...")
    var eccHandles = [SecureEnclave.P256.Signing.PrivateKey]()
    var eccCreated = [Bool]()
    for account in EnclaveKeyStore.p256Accounts {
        let (handle, created) = try EnclaveKeyStore.loadOrCreateP256(
            account: account,
            context: context
        )
        eccHandles.append(handle)
        eccCreated.append(created)
    }
    let eccPublicKeys = eccHandles.map { $0.publicKey.rawRepresentation }
    guard Set(mlPublicKeys).count == HybridLsig.keyCount,
        Set(eccPublicKeys).count == HybridLsig.keyCount
    else {
        throw DemoError("Public keys within each family must be different")
    }

    let publicKeyBytes1 = [UInt8](mlPublicKeys[0])
    let (salt, fundingSender) = try canonicalAddressSalt(
        scheme: .mlDsa65,
        publicKey: publicKeyBytes1
    )
    logEvent("ML-DSA keys created: \(created1), \(created2), \(created3)")
    logEvent("P-256 keys created: \(eccCreated)")
    logEvent("Distinct keys per family: 3 ECC + 3 ML-DSA")
    logEvent("Existing funding account: \(fundingSender)")

    let commitments = try HybridLsig.commitments(
        eccPublicKeys: eccPublicKeys,
        mlPublicKeys: mlPublicKeys
    )
    for (index, commitment) in commitments.ecc.enumerated() {
        logEvent("ECC commitment \(index + 1): \(commitment.base64EncodedString())")
    }
    for (index, commitment) in commitments.ml.enumerated() {
        logEvent("ML-DSA commitment \(index + 1): \(commitment.base64EncodedString())")
    }

    let client = AlgodClient(baseURL: "https://fnet-api.4160.nodely.dev")
    logEvent("Algod: https://fnet-api.4160.nodely.dev")
    let params = try await client.transactionParams()
    logEvent("Genesis ID: \(params.genesisID)")
    logEvent("Consensus version: \(params.consensusVersion)")
    logEvent("Last round: \(params.lastRound)")

    var escrow: Address?
    var program = [UInt8]()
    var usedNonce: UInt64?
    for candidate in 0..<256 {
        let nonce = UInt64(candidate)
        let teal = try HybridLsig.teal(
            eccCommitments: commitments.ecc,
            mlCommitments: commitments.ml,
            nonce: nonce
        )
        if candidate == 0 {
            logEvent("Compiling hybrid 2-of-3 ECC + 2-of-3 ML-DSA TEAL...")
        }
        let compiled = try await client.tealCompile(source: Array(teal.utf8))
        let candidateProgram = compiled.result.bytes
        let candidateEscrow = LogicSignature(logic: Bytes(candidateProgram)).programAddress()
        guard compiled.hash == candidateEscrow.description else {
            throw DemoError("Algod returned an unexpected program hash")
        }
        if candidateEscrow.isOffEd25519Curve {
            escrow = candidateEscrow
            program = candidateProgram
            usedNonce = nonce
            break
        }
        logEvent("Program address was on the Ed25519 curve; trying nonce \(nonce + 1)...")
    }
    guard let escrow, let usedNonce else {
        throw DemoError("Could not find an off-curve escrow address after 256 nonces")
    }
    logEvent("TEAL version: 14; independent thresholds: 2-of-3 ECC AND 2-of-3 ML-DSA")
    logEvent("TEAL nonce: \(usedNonce)")
    logEvent("Compiled program size: \(program.count) bytes")
    logEvent("Off-curve escrow address: \(escrow)")

    let fundingGoal: UInt64 = 200_000
    let existingEscrow = try await accountIfExists(client, address: escrow)
    let escrowBalance = existingEscrow?.amountWithoutPendingRewards ?? 0
    if escrowBalance < fundingGoal {
        let topUp = fundingGoal - escrowBalance
        let funder = try await client.accountInformation(address: fundingSender)
        if let authAddr = funder.authAddr, authAddr != fundingSender {
            throw DemoError("Funding account is rekeyed to \(authAddr)")
        }
        let fundingFee = max(params.minFee * 2, params.fee)
        try requireSpendable(funder, amount: topUp, fee: fundingFee, label: "Funding account")
        let fundingTransaction = try makePayment(
            sender: fundingSender,
            receiver: escrow,
            amount: topUp,
            fee: fundingFee,
            params: params,
            note: "Fund hybrid ECC + ML-DSA escrow"
        )
        logEvent("Funding escrow with \(topUp) microAlgos...")
        logEvent("Funding transaction ID: \(fundingTransaction.id())")
        logEvent("Signing funding transaction with the existing native key...")
        let funding = try signNative(
            transaction: fundingTransaction,
            handle: handle1,
            publicKeyBytes: publicKeyBytes1,
            salt: salt
        )
        logEvent("Funding signature verified: \(funding.signatures[0].count) bytes")
        logEvent("Simulating funding transaction...")
        let simulation = try await simulate(client, prepared: funding)
        logEvent("Funding simulation succeeded at round \(simulation.lastRound)")
        logEvent("Broadcasting funding transaction...")
        try await submit(client, prepared: funding)
        logEvent("Funding submission accepted; waiting for confirmation...")
        guard let round = try await waitForConfirmation(client, txid: fundingTransaction.id())
        else {
            throw DemoError("Funding transaction was accepted but not confirmed within 30 seconds")
        }
        logEvent("Funding confirmed round: \(round)")
    } else {
        logEvent("Escrow already funded with \(escrowBalance) microAlgos; skipping funding")
    }

    guard let escrowAccount = try await accountIfExists(client, address: escrow) else {
        throw DemoError("Escrow account does not exist after funding")
    }
    let amount: UInt64 = 5_000
    // Covers four signature verifications and large-argument surcharges.
    // Simulation remains mandatory before the real broadcast.
    let fee = max(params.minFee * 5, params.fee)
    try requireSpendable(escrowAccount, amount: amount, fee: fee, label: "Escrow")
    let transaction = try makePayment(
        sender: escrow,
        receiver: escrow,
        amount: amount,
        fee: fee,
        params: params,
        note:
            "Hybrid 2-of-3 ECC + ML-DSA from Apple's Secure Enclave | https://github.com/joe-p/algorand-pq-apple-secure-enclave"
    )
    let eccSignerIndices = [1, 2]
    let mlSignerIndices = [1, 2]
    logEvent("Demo ECC signers: participants 2 + 3")
    logEvent("Demo ML-DSA signers: participants 2 + 3 (pairs may differ)")
    logEvent("Hybrid self-payment amount: \(amount) microAlgos")
    logEvent("Hybrid transaction fee budget: \(fee) microAlgos")
    logEvent("Valid rounds: \(transaction.header.firstValid)...\(transaction.header.lastValid)")
    logEvent("Hybrid transaction ID: \(transaction.id())")

    logEvent("Signing with two P-256 keys and two ML-DSA keys...")
    let prepared = try signHybrid(
        transaction: transaction,
        program: program,
        eccHandles: eccHandles,
        mlHandles: mlHandles,
        eccPublicKeys: eccPublicKeys,
        mlPublicKeys: mlPublicKeys,
        eccSignerIndices: eccSignerIndices,
        mlSignerIndices: mlSignerIndices
    )
    let eccArgumentBytes = eccSignerIndices.reduce(0) {
        $0 + eccPublicKeys[$1].count + HybridLsig.eccSignatureSize
    }
    let mlArgumentBytes = mlSignerIndices.reduce(0) {
        $0 + mlPublicKeys[$1].count + HybridLsig.mlSignatureSize
    }
    logEvent("All four signatures verified locally; ECC signatures are lower-S")
    logEvent("Signature sizes (ECC, ECC, ML-DSA, ML-DSA): \(prepared.signatures.map { $0.count })")
    logEvent("Total LogicSig argument bytes: \(eccArgumentBytes + mlArgumentBytes)")
    logEvent("Signed transaction size: \(prepared.encoded.count) bytes")
    logEvent("Simulating hybrid LogicSig transaction...")
    let simulation = try await simulate(client, prepared: prepared)
    logEvent("Hybrid simulation succeeded at round \(simulation.lastRound)")

    logEvent("Broadcasting hybrid LogicSig transaction...")
    try await submit(client, prepared: prepared)
    logEvent("Hybrid submission accepted; waiting for confirmation...")
    if let round = try await waitForConfirmation(client, txid: transaction.id()) {
        logEvent("Hybrid LogicSig confirmed round: \(round)")
    } else {
        logEvent("Hybrid confirmation: still pending after 30 seconds")
    }
}

do {
    try await runDemo()
} catch {
    FileHandle.standardError.write(Data("Error: \(error)\n".utf8))
    exit(1)
}
