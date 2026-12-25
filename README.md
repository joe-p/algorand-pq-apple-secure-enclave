# Algorand PQ Hybrid Signing From Apple's Secure Enclave

Algorand v44 consensus will include support for ML-DSA native accounts and an ML-DSA opcode. This repo includes a demo against fnet (which is currently running a preview of consensus v44) that demonstrates signing a transaction with hyrbid ML-DSA-65 and P256 keypairs from Apple's secure ecnalve. *The keys never leave the enclave* meaning it's impossible for a malicious program, even one with full OS access, to exfiltrate the private key. Each signature requires user authentication. In this demo passwords are accepted, but programs can also required biometrics only (touch ID/face ID).

This repo demonstrates an n of M scheme where each n is both a P256 (ECC) signature and a ML-DSA-65 (PQ/Lattice) keypair. Since keys are not recoverable from the enclave, the idea is that a user would register at least two devices as signers. If one is lost or destroyed, they can use Algorand's native rekey capability to rotate to a new contract with one or more new devices registered as signers.

## Demo Transaction Group

<!-- BEGIN AUTO-GENERATED DEMO LINKS -->
- Group: [AlgoSurf](https://fnet.algo.surf/group/IkQ12rITkXBn1Yt6Se%2FcwfgDReA2dvlG4KWdHiO1aDU=/27838921/transactions) | [Lora](https://lora.algokit.io/fnet/block/27838921/group/IkQ12rITkXBn1Yt6Se%2FcwfgDReA2dvlG4KWdHiO1aDU%3D)
- Native ML-DSA-65 Transaction: [AlgoSurf](https://fnet.algo.surf/transaction/VK2YGPWCBAWNX6NFILWCNMAUHBEZAIKPCWXUMKQTYRH6W2UJDDWA) | [Lora](https://lora.algokit.io/fnet/transaction/VK2YGPWCBAWNX6NFILWCNMAUHBEZAIKPCWXUMKQTYRH6W2UJDDWA)
- 2/3 Hybrid P256 and ML-DSA-65 Transaction: [AlgoSurf](https://fnet.algo.surf/transaction/DXNXDD4EAPRBCLHMPSJZWAGVQL7XDAD7OIWXIEJWHC7AI4H3HMGA) | [Lora](https://lora.algokit.io/fnet/transaction/DXNXDD4EAPRBCLHMPSJZWAGVQL7XDAD7OIWXIEJWHC7AI4H3HMGA)
<!-- END AUTO-GENERATED DEMO LINKS -->

## Swift SDK

This demo uses a Swift SDK that was generated from a few sources:

- REST models are deterministically generated from the go-algorand OAS
- Protocol models (Transaction, SignedTransaction, etc.) are deterministically generated using the go-algorand structs as the source of truth
- SDK functionality (address derivation, group ID calculation, etc.) are generated from an agent skill that uses a Rust implementation as the source of truth

This approach should be applicable to most other languages with minimal human intervention

## Other Devices

Apple devices are targeted here because Apple supports ML-DSA keys directly in the enclave. Other devices, such as Android devices, may support ML-DSA signing in the OS, but not yet in the enclave. You can, however, use symmetric encpytion from the enclave to store keys encrypted at rest, but this will expose the key in OS memory when it is decrypted. 
