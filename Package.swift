// swift-tools-version: 6.2

import PackageDescription

let package = Package(
    name: "EnclaveMLDSADemo",
    platforms: [
        .macOS(.v26),
    ],
    products: [
        .executable(name: "EnclaveMLDSADemo", targets: ["EnclaveMLDSADemo"]),
    ],
    dependencies: [
        .package(path: "algorand-oas3-generator/internal/swift/testdata/snapshot"),
    ],
    targets: [
        .executableTarget(
            name: "EnclaveMLDSADemo",
            dependencies: [
                .product(name: "AlgorandProtocol", package: "snapshot"),
                .product(name: "AlgorandAlgod", package: "snapshot"),
            ]
        ),
    ]
)
