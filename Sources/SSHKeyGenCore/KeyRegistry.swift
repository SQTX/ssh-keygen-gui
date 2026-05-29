import Foundation

public struct KeyEntry: Equatable, Sendable {
    public let name: String
    public let comment: String
    public let fingerprint: String?

    public init(name: String, comment: String, fingerprint: String? = nil) {
        self.name = name
        self.comment = comment
        self.fingerprint = fingerprint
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

    public func append(name: String, comment: String, fingerprint: String? = nil) throws {
        var entries = try load()
        entries.append(KeyEntry(name: name, comment: comment, fingerprint: fingerprint))
        try save(entries)
    }

    public func ensureExists() throws {
        if !fileManager.fileExists(atPath: fileURL.path) {
            try save([])
        }
    }

    private func save(_ entries: [KeyEntry]) throws {
        let text = entries.map { entry -> String in
            var line = "\(entry.name): \(entry.comment)"
            if let fp = entry.fingerprint, !fp.isEmpty {
                line += " \(fp)"
            }
            return line
        }.joined(separator: "\n")
        let sealed = try crypto.seal(Data(text.utf8))
        try sealed.write(to: fileURL, options: .atomic)
        try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileURL.path)
    }

    /// Parses `name: comment SHA256:...` lines. Splits on the FIRST colon for the
    /// name. If the last whitespace token of the remainder starts with `SHA256:`
    /// it is taken as the fingerprint; otherwise the fingerprint is nil (this is
    /// how legacy `name: comment` lines parse).
    static func parse(_ text: String) -> [KeyEntry] {
        text.split(separator: "\n", omittingEmptySubsequences: true).compactMap { line in
            guard let idx = line.firstIndex(of: ":") else { return nil }
            let name = line[..<idx].trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { return nil }
            var rest = line[line.index(after: idx)...].trimmingCharacters(in: .whitespaces)
            var fingerprint: String? = nil
            if let spaceRange = rest.range(of: " ", options: .backwards) {
                let lastToken = String(rest[spaceRange.upperBound...])
                if lastToken.hasPrefix("SHA256:") {
                    fingerprint = lastToken
                    rest = String(rest[..<spaceRange.lowerBound]).trimmingCharacters(in: .whitespaces)
                }
            } else if rest.hasPrefix("SHA256:") {
                fingerprint = rest
                rest = ""
            }
            return KeyEntry(name: name, comment: rest, fingerprint: fingerprint)
        }
    }
}
