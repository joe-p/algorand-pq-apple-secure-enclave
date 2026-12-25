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
    logEvent("Loading or creating two device keys...")
    let (handle1, created1) = try EnclaveKeyStore.loadOrCreate(
        account: EnclaveKeyStore.primaryAccount,
        context: context
    )
    let (handle2, created2) = try EnclaveKeyStore.loadOrCreate(
        account: EnclaveKeyStore.secondaryAccount,
        context: context
    )
    let publicKey1 = handle1.publicKey
    let publicKey2 = handle2.publicKey
    let publicKeyBytes1 = [UInt8](publicKey1.rawRepresentation)
    let publicKeyBytes2 = [UInt8](publicKey2.rawRepresentation)
    guard publicKeyBytes1 != publicKeyBytes2 else {
        throw DemoError("The two device keys must be different")
    }
    let (salt, fundingSender) = try canonicalAddressSalt(
        scheme: .mlDsa65,
        publicKey: publicKeyBytes1
    )
    logEvent("Key 1: \(created1 ? "created and saved" : "reused")")
    logEvent("Key 2: \(created2 ? "created and saved" : "reused")")
    logEvent("Distinct ML-DSA-65 public keys: true")
    logEvent("Existing funding account: \(fundingSender)")

    let client = AlgodClient(baseURL: "https://fnet-api.4160.nodely.dev")
    logEvent("Algod: https://fnet-api.4160.nodely.dev")
    let params = try await client.transactionParams()
    logEvent("Genesis ID: \(params.genesisID)")
    logEvent("Consensus version: \(params.consensusVersion)")
    logEvent("Last round: \(params.lastRound)")

    // A classic LogicSig escrow must be off the Ed25519 curve on FNet6.
    // Vary a harmless popped nonce rather than bypassing that check.
    var escrow: Address?
    var program = [UInt8]()
    var usedNonce: UInt64?
    for candidate in 0..<256 {
        let nonce = UInt64(candidate)
        let teal = TwoKeyLsig.teal(
            publicKey1: publicKey1.rawRepresentation,
            publicKey2: publicKey2.rawRepresentation,
            nonce: nonce
        )
        if candidate == 0 {
            logEvent("Compiling two-key TEAL with Algod...")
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
    logEvent("TEAL version: 14; verify opcode: mldsa_verify MLDSA65 (twice)")
    logEvent("TEAL nonce: \(usedNonce)")
    logEvent("Compiled program size: \(program.count) bytes")
    logEvent("Off-curve escrow address: \(escrow)")

    // Fund only when needed, making retries after a simulation failure inexpensive.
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
            note: "Fund two-key ML-DSA escrow"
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
        guard let round = try await waitForConfirmation(client, txid: fundingTransaction.id()) else {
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
    // Includes the base fee, large program/argument surcharges, and two verify opcodes.
    // Simulation remains mandatory before the real broadcast.
    let fee = max(params.minFee * 5, params.fee)
    try requireSpendable(escrowAccount, amount: amount, fee: fee, label: "Escrow")
    let transaction = try makePayment(
        sender: escrow,
        receiver: escrow,
        amount: amount,
        fee: fee,
        params: params,
        note: "Two-key ML-DSA LogicSig over TxID"
    )
    logEvent("LogicSig self-payment amount: \(amount) microAlgos")
    logEvent("LogicSig transaction fee budget: \(fee) microAlgos")
    logEvent("Valid rounds: \(transaction.header.firstValid)...\(transaction.header.lastValid)")
    logEvent("LogicSig transaction ID: \(transaction.id())")

    logEvent("Signing the raw 32-byte transaction ID with both device keys...")
    let prepared = try signTwoKey(
        transaction: transaction,
        program: program,
        handle1: handle1,
        handle2: handle2
    )
    logEvent("Both ML-DSA signatures verified locally")
    logEvent("Signature sizes: \(prepared.signatures.map { $0.count }) bytes")
    logEvent("LogicSig signature argument bytes: \(prepared.signatures.reduce(0) { $0 + $1.count })")
    logEvent("Signed transaction size: \(prepared.encoded.count) bytes")
    logEvent("Simulating two-key LogicSig transaction...")
    let simulation = try await simulate(client, prepared: prepared)
    logEvent("LogicSig simulation succeeded at round \(simulation.lastRound)")

    logEvent("Broadcasting two-key LogicSig transaction...")
    try await submit(client, prepared: prepared)
    logEvent("LogicSig submission accepted; waiting for confirmation...")
    if let round = try await waitForConfirmation(client, txid: transaction.id()) {
        logEvent("LogicSig confirmed round: \(round)")
    } else {
        logEvent("LogicSig confirmation: still pending after 30 seconds")
    }
}

do {
    try await runDemo()
} catch {
    FileHandle.standardError.write(Data("Error: \(error)\n".utf8))
    exit(1)
}
