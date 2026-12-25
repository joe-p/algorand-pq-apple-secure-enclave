import AlgorandProtocol
import Foundation

enum ReadmeUpdater {
    private static let beginMarker = "<!-- BEGIN AUTO-GENERATED DEMO LINKS -->"
    private static let endMarker = "<!-- END AUTO-GENERATED DEMO LINKS -->"

    @discardableResult
    static func update(
        groupID: TransactionId,
        round: UInt64,
        fundingTxid: TransactionId,
        hybridTxid: TransactionId
    ) throws -> URL {
        let url = ProcessInfo.processInfo.environment["ALGORAND_DEMO_README"]
            .map { URL(fileURLWithPath: $0) }
            ?? URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
                .appendingPathComponent("README.md")
        try update(
            at: url,
            groupID: groupID,
            round: round,
            fundingTxid: fundingTxid,
            hybridTxid: hybridTxid
        )
        return url
    }

    static func update(
        at url: URL,
        groupID: TransactionId,
        round: UInt64,
        fundingTxid: TransactionId,
        hybridTxid: TransactionId
    ) throws {
        let groupBase64 = Data(groupID.bytes).base64EncodedString()
        guard let encodedGroup = groupBase64.addingPercentEncoding(
            withAllowedCharacters: .alphanumerics
        ) else {
            throw DemoError("Could not URL-encode the group digest")
        }

        let groupLink = "https://lora.algokit.io/fnet/block/\(round)/group/\(encodedGroup)"
        let fundingLink = "https://lora.algokit.io/fnet/transaction/\(fundingTxid)"
        let hybridLink = "https://lora.algokit.io/fnet/transaction/\(hybridTxid)"
        let links = [
            "Group: \(groupLink)",
            "Native ML-DSA-65 Transaction: \(fundingLink)",
            "2/3 Hybrid P256 and ML-DSA-65 Transaction: \(hybridLink)",
        ].joined(separator: "\n")

        var readme = try String(contentsOf: url, encoding: .utf8)
        guard let beginRange = readme.range(of: beginMarker),
              let endRange = readme.range(of: endMarker),
              beginRange.upperBound <= endRange.lowerBound else {
            throw DemoError("README auto-generated link markers are missing: \(url.path)")
        }
        let replacement = "\(beginMarker)\n\(links)\n\(endMarker)"
        readme.replaceSubrange(
            beginRange.lowerBound..<endRange.upperBound,
            with: replacement
        )
        guard let data = readme.data(using: .utf8) else {
            throw DemoError("Could not encode README as UTF-8")
        }
        try data.write(to: url, options: .atomic)
    }
}
