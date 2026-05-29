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

/// Builds the saved-keys display list from the registry.
/// - Uses the fingerprint stored in the registry (last 4 chars), not a live
///   recompute.
/// - Shows only keys whose `<sshDirectory>/<name>.pub` file still exists, so
///   deleted keys drop off the list on refresh (the registry record is kept).
public struct KeyListLoader {
    private let registry: KeyRegistry
    private let sshDirectory: URL
    private let fileManager: FileManager

    public init(registry: KeyRegistry,
                sshDirectory: URL,
                fileManager: FileManager = .default) {
        self.registry = registry
        self.sshDirectory = sshDirectory
        self.fileManager = fileManager
    }

    public func load() throws -> [KeyListEntry] {
        try registry.load().compactMap { entry in
            let pubPath = sshDirectory.appendingPathComponent(entry.name + ".pub").path
            guard fileManager.fileExists(atPath: pubPath) else { return nil }
            let suffix = entry.fingerprint.map { String($0.suffix(4)) }
            return KeyListEntry(name: entry.name, comment: entry.comment, fingerprintSuffix: suffix)
        }
    }
}
