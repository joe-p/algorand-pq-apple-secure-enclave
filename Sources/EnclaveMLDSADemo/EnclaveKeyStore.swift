import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum EnclaveKeyStore {
    private static let service = "net.joe-p.algorand-apple-mldsa.EnclaveMLDSADemo"
    static let primaryAccount = "SecureEnclave.MLDSA65"
    static let secondaryAccount = "SecureEnclave.MLDSA65.2"
    static let tertiaryAccount = "SecureEnclave.MLDSA65.3"
    static let p256Accounts = [
        "SecureEnclave.P256.1",
        "SecureEnclave.P256.2",
        "SecureEnclave.P256.3",
    ]

    static func makeAuthenticationContext() throws -> LAContext {
        let context = LAContext()
        context.localizedReason = "Unlock the Algorand demo keys"
        // Prevent cross-run reuse; the same context can still be reused within this run.
        context.touchIDAuthenticationAllowableReuseDuration = 0

        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            let reason = policyError?.localizedDescription ?? "no biometry or passcode is available"
            throw DemoError("User authentication is unavailable: \(reason)")
        }
        return context
    }

    static func loadOrCreate(
        account: String,
        context: LAContext
    ) throws -> (handle: SecureEnclave.MLDSA65.PrivateKey, created: Bool) {
        let access = try makeAccessControl()
        if let savedData = try readKeyData(account: account, context: context) {
            let handle = try SecureEnclave.MLDSA65.PrivateKey(
                dataRepresentation: savedData,
                authenticationContext: context
            )
            return (handle, false)
        }

        let handle = try SecureEnclave.MLDSA65.PrivateKey(
            accessControl: access,
            authenticationContext: context
        )
        try writeKeyData(account: account, handle.dataRepresentation)
        return (handle, true)
    }

    static func loadOrCreateP256(
        account: String,
        context: LAContext
    ) throws -> (handle: SecureEnclave.P256.Signing.PrivateKey, created: Bool) {
        let access = try makeAccessControl()
        if let savedData = try readKeyData(account: account, context: context) {
            let handle = try SecureEnclave.P256.Signing.PrivateKey(
                dataRepresentation: savedData,
                authenticationContext: context
            )
            return (handle, false)
        }

        let handle = try SecureEnclave.P256.Signing.PrivateKey(
            compactRepresentable: true,
            accessControl: access,
            authenticationContext: context
        )
        try writeKeyData(account: account, handle.dataRepresentation)
        return (handle, true)
    }

    private static func makeAccessControl() throws -> SecAccessControl {
        // This accessibility supports these keys on the target Mac; userPresence gates key use.
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            nil
        ) else {
            throw DemoError("Could not create Secure Enclave access control")
        }
        return access
    }

    private static func readKeyData(account: String, context: LAContext) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnData as String: true,
            kSecUseAuthenticationContext as String: context,
        ]

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw keychainError("read", status: status)
        }
        guard let data = result as? Data else {
            throw DemoError("Keychain returned invalid data for the demo key")
        }
        return data
    }

    private static func writeKeyData(account: String, _ data: Data) throws {
        // The opaque blob retains the Secure Enclave ACL. A second Keychain ACL would
        // require extra entitlements for this command-line target and cause another prompt.
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrLabel as String: "Algorand ML-DSA demo key (\(account))",
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: data,
        ]

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw keychainError("write", status: status)
        }
    }

    private static func keychainError(_ operation: String, status: OSStatus) -> DemoError {
        if status == errSecUserCanceled {
            return DemoError("Authentication was canceled during Keychain \(operation)")
        }
        if let message = SecCopyErrorMessageString(status, nil) as String? {
            return DemoError("Keychain \(operation) failed: \(message)")
        }
        return DemoError("Keychain \(operation) failed with status \(status)")
    }
}
