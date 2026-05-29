import Foundation

public struct KeyListEntry: Equatable, Sendable {
    public let name: String
    public let comment: String
    public let fingerprintSuffix: String?

    public init(name: String, comment: String, fingerprintSuffix: String?) {
        self.name = name
        self.comment = comment
        self.fingerprintSuffix = fingerprintSuffix
    }
}

/// Builds the display list for the saved-keys panel: registry entries plus the
/// last 4 characters of each key's fingerprint, resolved from
/// `<sshDirectory>/<name>.pub`.
public struct KeyListLoader {
    private let registry: KeyRegistry
    private let sshDirectory: URL
    private let fingerprintProvider: (String) -> String?

    public init(registry: KeyRegistry,
                sshDirectory: URL,
                fingerprintProvider: @escaping (String) -> String? = { Fingerprinter().fingerprint(ofPublicKeyAt: $0) }) {
        self.registry = registry
        self.sshDirectory = sshDirectory
        self.fingerprintProvider = fingerprintProvider
    }

    public func load() throws -> [KeyListEntry] {
        try registry.load().map { entry in
            let pubPath = sshDirectory.appendingPathComponent(entry.name + ".pub").path
            let suffix = fingerprintProvider(pubPath).map { String($0.suffix(4)) }
            return KeyListEntry(name: entry.name, comment: entry.comment, fingerprintSuffix: suffix)
        }
    }
}
