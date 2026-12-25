# Algorand PQ Hybrid Signing From Apple's Secure Enclave

Algorand v44 consensus will include support for ML-DSA native accounts and an ML-DSA opcode. This repo includes a demo against fnet (which is currently running a preview of consensus v44) that demonstrates signing a transaction with hyrbid ML-DSA-65 and P256 keypairs from Apple's secure ecnalve. **The keys never leave the enclave** meaning it's impossible for a malicious program, even one with full OS access, to exfiltrate the private key. Each signature requires user authentication. In this demo passwords are accepted, but programs can also required biometrics only (touch ID/face ID).

This repo demonstrates an n of M scheme where each n is both a P256 (ECC) signature and a ML-DSA-65 (PQ/Lattice) keypair. Since keys are not recoverable from the enclave, the idea is that a user would register at least two devices as signers. If one is lost or destroyed, they can use Algorand's native rekey capability to rotate to a new contract with one or more new devices registered as signers.

## Demo Transaction Group

<!-- BEGIN AUTO-GENERATED DEMO LINKS -->
- Group: [AlgoSurf](https://fnet.algo.surf/group/mwV7xw7CKtasmbWCJQb2OL+RHYBSahM1VQA%2FwCT1egM=/27839031/transactions) | [Lora](https://lora.algokit.io/fnet/block/27839031/group/mwV7xw7CKtasmbWCJQb2OL%2BRHYBSahM1VQA%2FwCT1egM%3D)
- Native ML-DSA-65 Transaction: [AlgoSurf](https://fnet.algo.surf/transaction/H2P5FH6BWBQ2WCKG2OGPCRGPXJY2SYQCO7MDEEYCBIXHQ64WN6TQ) | [Lora](https://lora.algokit.io/fnet/transaction/H2P5FH6BWBQ2WCKG2OGPCRGPXJY2SYQCO7MDEEYCBIXHQ64WN6TQ)
- 2/3 Hybrid P256 and ML-DSA-65 Transaction: [AlgoSurf](https://fnet.algo.surf/transaction/3MMILQLBUZ5FYKDF3R6ICEAI7IQUTZPHAIJMPZUFMPFITSU6N2IQ) | [Lora](https://lora.algokit.io/fnet/transaction/3MMILQLBUZ5FYKDF3R6ICEAI7IQUTZPHAIJMPZUFMPFITSU6N2IQ)
<!-- END AUTO-GENERATED DEMO LINKS -->

## Swift SDK

This demo uses a Swift SDK that was generated from a few sources:

- REST models are deterministically generated from the go-algorand OAS
- Protocol models (Transaction, SignedTransaction, etc.) are deterministically generated using the go-algorand structs as the source of truth
- SDK functionality (address derivation, group ID calculation, etc.) are generated from an agent skill that uses a Rust implementation as the source of truth

This approach should be applicable to most other languages with minimal human intervention

## Other Devices

Apple devices are targeted here because Apple supports ML-DSA keys directly in the enclave. Other devices, such as Android devices, may support ML-DSA signing in the OS, but not yet in the enclave. You can, however, use symmetric encpytion from the enclave to store keys encrypted at rest, but this will expose the key in OS memory when it is decrypted.

## Limitations

Due to the current lsig opcode and arg limits the max threshold is 2. This could be increased if additional transactions are added to the group with data read from note fields, but that hurts the ergonomics of practically using the account with today's ecosystem.

## Native Hybrid Signatures

This repo uses a logic signature to implement the hybrid multisig. It should be noted that hybrid signatures are being worked on as a native protocol feature. The scheme in this demo, however, is not possible to define with native hybrid signatures (as of [0c4a9b6fe0a6bf43f957042e077e7cc7f5bdef9c](https://github.com/algorand/go-algorand/tree/0c4a9b6fe0a6bf43f957042e077e7cc7f5bdef9c)) since it uses a per-key weight system that makes it hard to concretely define thresholds for different schemes.
