import Foundation

public struct KeyEntry: Equatable, Sendable {
    public let name: String
    public let comment: String

    public init(name: String, comment: String) {
        self.name = name
        self.comment = comment
    }
}

public struct KeyRegistry {
    private let fileURL: URL
    private let crypto: RegistryCrypto
    private let fileManager: FileManager

    public init(fileURL: URL, crypto: RegistryCrypto, fileManager: FileManager = .default) {
        self.fileURL = fileURL
        self.crypto = crypto
        self.fileManager = fileManager
    }

    public func load() throws -> [KeyEntry] {
        guard fileManager.fileExists(atPath: fileURL.path) else { return [] }
        let data = try Data(contentsOf: fileURL)
        if data.isEmpty { return [] }
        let plain = try crypto.open(data)
        let text = String(data: plain, encoding: .utf8) ?? ""
        return Self.parse(text)
    }

    public func append(name: String, comment: String) throws {
        var entries = try load()
        entries.append(KeyEntry(name: name, comment: comment))
        try save(entries)
    }

    public func ensureExists() throws {
        if !fileManager.fileExists(atPath: fileURL.path) {
            try save([])
        }
    }

    private func save(_ entries: [KeyEntry]) throws {
        let text = entries.map { "\($0.name): \($0.comment)" }.joined(separator: "\n")
        let sealed = try crypto.seal(Data(text.utf8))
        try sealed.write(to: fileURL, options: .atomic)
        try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
    }

    /// Parses `name: comment` lines. Splits on the FIRST colon so comments may
    /// themselves contain colons.
    static func parse(_ text: String) -> [KeyEntry] {
        text.split(separator: "\n", omittingEmptySubsequences: true).compactMap { line in
            guard let idx = line.firstIndex(of: ":") else { return nil }
            let name = line[..<idx].trimmingCharacters(in: .whitespaces)
            let comment = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
            return KeyEntry(name: name, comment: comment)
        }
    }
}
