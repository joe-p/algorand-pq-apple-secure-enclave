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

    static func makeAuthenticationContext(skipAuth: Bool) throws -> LAContext? {
        if skipAuth {
            return nil
        }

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
        context: LAContext?,
        skipAuth: Bool = false
    ) throws -> (handle: SecureEnclave.MLDSA65.PrivateKey, created: Bool) {
        let access = try makeAccessControl(skipAuth: skipAuth)
        let storageAccount = storageAccount(account, skipAuth: skipAuth)
        let savedData = try skipAuth
            ? readKeyFile(account: storageAccount)
            : readKeyData(account: storageAccount, context: context)
        if let savedData {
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
        if skipAuth {
            try writeKeyFile(account: storageAccount, handle.dataRepresentation)
        } else {
            try writeKeyData(account: storageAccount, handle.dataRepresentation)
        }
        return (handle, true)
    }

    static func loadOrCreateP256(
        account: String,
        context: LAContext?,
        skipAuth: Bool = false
    ) throws -> (handle: SecureEnclave.P256.Signing.PrivateKey, created: Bool) {
        let access = try makeAccessControl(skipAuth: skipAuth)
        let storageAccount = storageAccount(account, skipAuth: skipAuth)
        let savedData = try skipAuth
            ? readKeyFile(account: storageAccount)
            : readKeyData(account: storageAccount, context: context)
        if let savedData {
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
        if skipAuth {
            try writeKeyFile(account: storageAccount, handle.dataRepresentation)
        } else {
            try writeKeyData(account: storageAccount, handle.dataRepresentation)
        }
        return (handle, true)
    }

    private static func storageAccount(_ account: String, skipAuth: Bool) -> String {
        // Keep no-auth test keys separate from keys protected by userPresence.
        skipAuth ? account + ".skipAuth" : account
    }

    private static func makeAccessControl(skipAuth: Bool) throws -> SecAccessControl {
        // This accessibility supports these keys on the target Mac; userPresence gates key use.
        let flags: SecAccessControlCreateFlags = skipAuth ? [.privateKeyUsage] : [.privateKeyUsage, .userPresence]
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            flags,
            nil
        ) else {
            throw DemoError("Could not create Secure Enclave access control")
        }
        return access
    }

    private static func readKeyData(account: String, context: LAContext?) throws -> Data? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecReturnData as String: true,
        ]
        if let context {
            query[kSecUseAuthenticationContext as String] = context
        }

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

    private static func skipAuthKeyURL(account: String) throws -> URL {
        let base = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        let directory = base.appendingPathComponent("EnclaveMLDSADemo", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return directory.appendingPathComponent("\(account).key")
    }

    private static func readKeyFile(account: String) throws -> Data? {
        let url = try skipAuthKeyURL(account: account)
        guard FileManager.default.fileExists(atPath: url.path) else {
            return nil
        }
        return try Data(contentsOf: url)
    }

    private static func writeKeyFile(account: String, _ data: Data) throws {
        // The Secure Enclave key blob is already encrypted and unusable off this Mac.
        // Storing it in a file avoids Keychain ACL prompts for the no-auth test keys.
        let url = try skipAuthKeyURL(account: account)
        try data.write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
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
