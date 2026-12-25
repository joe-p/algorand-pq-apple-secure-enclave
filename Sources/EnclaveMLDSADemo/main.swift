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

private func runDemo(skipAuth: Bool) async throws {
    guard SecureEnclave.isAvailable else {
        throw DemoError("Secure Enclave is not available on this Mac")
    }
    logEvent("Secure Enclave: available")
    if skipAuth {
        logEvent("WARNING: --skip-auth enabled; using separate test keys without user-presence checks")
    }

    let keyCount = HybridLsig.defaultKeyCount
    let threshold = HybridLsig.defaultThreshold
    let context = try EnclaveKeyStore.makeAuthenticationContext(skipAuth: skipAuth)
    logEvent("Loading or creating \(keyCount) ML-DSA keys...")
    let (handle1, created1) = try EnclaveKeyStore.loadOrCreate(
        account: EnclaveKeyStore.primaryAccount,
        context: context,
        skipAuth: skipAuth
    )
    let (handle2, created2) = try EnclaveKeyStore.loadOrCreate(
        account: EnclaveKeyStore.secondaryAccount,
        context: context,
        skipAuth: skipAuth
    )
    let (handle3, created3) = try EnclaveKeyStore.loadOrCreate(
        account: EnclaveKeyStore.tertiaryAccount,
        context: context,
        skipAuth: skipAuth
    )
    let mlHandles = [handle1, handle2, handle3]
    let mlPublicKeys = mlHandles.map { $0.publicKey.rawRepresentation }

    logEvent("Loading or creating \(keyCount) P-256 keys...")
    var eccHandles = [SecureEnclave.P256.Signing.PrivateKey]()
    var eccCreated = [Bool]()
    for account in EnclaveKeyStore.p256Accounts {
        let (handle, created) = try EnclaveKeyStore.loadOrCreateP256(
            account: account,
            context: context,
            skipAuth: skipAuth
        )
        eccHandles.append(handle)
        eccCreated.append(created)
    }
    let eccPublicKeys = eccHandles.map { $0.publicKey.rawRepresentation }
    guard mlPublicKeys.count == keyCount, eccPublicKeys.count == keyCount,
        Set(mlPublicKeys).count == keyCount, Set(eccPublicKeys).count == keyCount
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
    logEvent("Distinct keys per family: \(keyCount) ECC + \(keyCount) ML-DSA")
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
            threshold: threshold,
            nonce: nonce
        )
        if candidate == 0 {
            logEvent("Compiling hybrid \(threshold)-of-\(keyCount) ECC + \(threshold)-of-\(keyCount) ML-DSA TEAL...")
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
    logEvent("TEAL version: 14; independent thresholds: \(threshold)-of-\(keyCount) ECC AND \(threshold)-of-\(keyCount) ML-DSA")
    logEvent("TEAL nonce: \(usedNonce)")
    logEvent("Compiled program size: \(program.count) bytes")
    logEvent("Off-curve escrow address: \(escrow)")

    let fundingGoal: UInt64 = 200_000
    let existingEscrow = try await accountIfExists(client, address: escrow)
    let escrowBalance = existingEscrow?.amountWithoutPendingRewards ?? 0
    guard escrowBalance < fundingGoal else {
        throw DemoError("Escrow already meets the funding goal; no atomic funding leg is needed")
    }
    let topUp = fundingGoal - escrowBalance
    let amount: UInt64 = 0
    let fee = max(params.minFee * 5, params.fee)
    let projectedBalance = escrowBalance + topUp
    let required = amount + fee

    guard projectedBalance >= required else {
        throw DemoError("Atomic funding does not cover the escrow close fee")
    }
    let fundingFee = max(params.minFee * 2, params.fee)
    _ = try await waitForSpendableBalance(
        client,
        address: fundingSender,
        amount: topUp,
        fee: fundingFee,
        label: "Funding account",
        dispenserURL: "https://fnet-dispenser.algorand.tech/",
        log: logEvent
    )

    // Build both unsigned transactions before assigning the group or signing either one.
    var transactions = [
        try makePayment(
            sender: fundingSender,
            receiver: escrow,
            amount: topUp,
            fee: fundingFee,
            params: params,
            note:
                "Native ML-DSA-65 from Apple's Secure Enclave | https://github.com/joe-p/algorand-pq-apple-secure-enclave"
        ),
        try makePayment(
            sender: escrow,
            receiver: fundingSender,
            amount: amount,
            fee: fee,
            params: params,
            note:
                "Hybrid \(threshold)-of-\(keyCount) P256 + ML-DSA-65 from Apple's Secure Enclave | https://github.com/joe-p/algorand-pq-apple-secure-enclave",
            closeRemainderTo: fundingSender
        ),
    ]
    let groupID = try Transaction.assignGroup(&transactions)
    let fundingTransaction = transactions[0]
    let transaction = transactions[1]
    let eccSignerIndices = Array((keyCount - threshold)..<keyCount)
    let mlSignerIndices = Array((keyCount - threshold)..<keyCount)
    logEvent("Atomic group ID: \(groupID)")
    logEvent("Funding transaction ID: \(fundingTransaction.id())")
    logEvent("Hybrid transaction ID: \(transaction.id())")
    logEvent("Atomic top-up: \(topUp) microAlgos; close fee: \(fee) microAlgos")
    logEvent("Expected close remainder to funder: \(projectedBalance - fee) microAlgos")
    logEvent("Valid rounds: \(transaction.header.firstValid)...\(transaction.header.lastValid)")

    logEvent("Signing group-aware funding payload with the existing native key...")
    let funding = try signNative(
        transaction: fundingTransaction,
        handle: handle1,
        publicKeyBytes: publicKeyBytes1,
        salt: salt
    )
    logEvent("Funding signature verified: \(funding.signatures[0].count) bytes")
    logEvent("Signing group-aware raw transaction ID with two P-256 and two ML-DSA keys...")
    let prepared = try signHybrid(
        transaction: transaction,
        program: program,
        threshold: threshold,
        eccHandles: eccHandles,
        mlHandles: mlHandles,
        eccPublicKeys: eccPublicKeys,
        mlPublicKeys: mlPublicKeys,
        eccSignerIndices: eccSignerIndices,
        mlSignerIndices: mlSignerIndices
    )
    let group = [funding, prepared]
    let eccArgumentBytes = eccSignerIndices.reduce(0) {
        $0 + eccPublicKeys[$1].count + HybridLsig.eccSignatureSize
    }
    let mlArgumentBytes = mlSignerIndices.reduce(0) {
        $0 + mlPublicKeys[$1].count + HybridLsig.mlSignatureSize
    }
    logEvent("All group signatures verified locally; ECC signatures are lower-S")
    logEvent("Signature sizes (ECC, ECC, ML-DSA, ML-DSA): \(prepared.signatures.map { $0.count })")
    logEvent("Total LogicSig argument bytes: \(eccArgumentBytes + mlArgumentBytes)")
    logEvent("Atomic group encoded size: \(group.reduce(0) { $0 + $1.encoded.count }) bytes")

    logEvent("Simulating atomic funding + escrow close group...")
    let simulation = try await simulateGroup(client, prepared: group)
    logEvent("Atomic group simulation succeeded at round \(simulation.lastRound)")
    logEvent("Broadcasting atomic funding + escrow close group...")
    try await submitGroup(client, prepared: group)
    logEvent("Atomic group accepted; waiting for both confirmations...")
    let rounds = try await waitForGroupConfirmation(
        client,
        txids: [fundingTransaction.id(), transaction.id()]
    )
    if let fundingRound = rounds[0], let hybridRound = rounds[1] {
        guard fundingRound == hybridRound else {
            throw DemoError("Atomic group transactions confirmed in different rounds")
        }
        logEvent("Atomic group confirmed round: \(hybridRound)")
        let closeInfo = try await client.pendingTransactionInformation(txid: transaction.id())
        guard let closingAmount = closeInfo.closingAmount else {
            throw DemoError("Confirmed close transaction did not report a closing amount")
        }
        guard closingAmount == projectedBalance - fee else {
            throw DemoError("Unexpected close remainder: \(closingAmount) microAlgos")
        }
        if let stillOpen = try await accountIfExists(client, address: escrow),
           stillOpen.amountWithoutPendingRewards != 0 {
            throw DemoError("Escrow still holds \(stillOpen.amountWithoutPendingRewards) microAlgos after close")
        }
        logEvent("Escrow closed with zero balance; returned \(closingAmount) microAlgos to funder")
        let updatedFunder = try await client.accountInformation(address: fundingSender)
        logEvent("Funder balance after close: \(updatedFunder.amountWithoutPendingRewards) microAlgos")
        do {
            let readmeURL = try ReadmeUpdater.update(
                groupID: groupID,
                round: hybridRound,
                fundingTxid: fundingTransaction.id(),
                hybridTxid: transaction.id()
            )
            logEvent("README links updated: \(readmeURL.path)")
        } catch {
            logEvent("WARNING: group confirmed and escrow closed, but README update failed: \(error)")
        }
        logEvent("Funding transaction ID: \(fundingTransaction.id())")
        logEvent("Hybrid transaction ID: \(transaction.id())")
    } else {
        logEvent("Atomic group confirmation pending: \(rounds)")
    }
}

let arguments = Set(CommandLine.arguments.dropFirst())
if arguments.contains("--help") || arguments.contains("-h") {
    print(
        """
        Usage: EnclaveMLDSADemo [--skip-auth]

        Options:
          --skip-auth   Use separate Secure Enclave test keys that do not require
                        Touch ID/password authentication.
          -h, --help    Show this help message.
        """
    )
    exit(0)
}
let knownArguments: Set<String> = ["--skip-auth"]
if let unknown = arguments.first(where: { !knownArguments.contains($0) }) {
    FileHandle.standardError.write(Data("Error: Unknown argument: \(unknown)\n".utf8))
    exit(2)
}

do {
    try await runDemo(skipAuth: arguments.contains("--skip-auth"))
} catch {
    FileHandle.standardError.write(Data("Error: \(error)\n".utf8))
    exit(1)
}
