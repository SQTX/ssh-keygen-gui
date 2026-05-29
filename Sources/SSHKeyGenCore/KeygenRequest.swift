import Foundation

public enum KeyAlgorithm: String, CaseIterable, Sendable {
    case ed25519
    case rsa
}

public enum RSABits: Int, CaseIterable, Sendable {
    case b2048 = 2048
    case b3072 = 3072
    case b4096 = 4096
}

public enum KeygenValidationError: Error, Equatable {
    case emptyFilename
    case invalidFilename
    case invalidComment
    case passphraseMismatch
    case outsideHome
}

public struct KeygenRequest: Equatable, Sendable {
    public let directory: URL
    public let filename: String
    public let algorithm: KeyAlgorithm
    public let bits: RSABits
    public let passphrase: String
    public let comment: String

    public var privateKeyURL: URL { directory.appendingPathComponent(filename) }
    public var publicKeyURL: URL { directory.appendingPathComponent(filename + ".pub") }

    public func arguments() -> [String] {
        var args = ["-t", algorithm.rawValue]
        if algorithm == .rsa {
            args += ["-b", String(bits.rawValue)]
        }
        args += ["-f", privateKeyURL.path]
        if !comment.isEmpty {
            args += ["-C", comment]
        }
        args += ["-N", passphrase]
        args += ["-q"]
        return args
    }
}

public enum KeygenValidator {
    static let filenamePattern = "^[A-Za-z0-9._-]+$"

    public static func make(
        rawDirectory: String,
        filename: String,
        algorithm: KeyAlgorithm,
        bits: RSABits,
        passphrase: String,
        confirmPassphrase: String,
        comment: String,
        homeDirectory: URL
    ) -> Result<KeygenRequest, KeygenValidationError> {
        guard !filename.isEmpty else { return .failure(.emptyFilename) }
        guard filename.range(of: filenamePattern, options: .regularExpression) != nil else {
            return .failure(.invalidFilename)
        }
        guard !comment.contains(where: { $0 == "\n" || $0 == "\r" }) else {
            return .failure(.invalidComment)
        }
        guard passphrase == confirmPassphrase else { return .failure(.passphraseMismatch) }

        let expanded = (rawDirectory as NSString).expandingTildeInPath
        let dirURL = URL(fileURLWithPath: expanded).standardizedFileURL
        // Resolve symlinks for the containment check so a symlink inside the
        // home tree cannot point the real write target outside it. Resolve both
        // sides; the stored directory stays the un-resolved standardized URL.
        let resolvedDir = dirURL.resolvingSymlinksInPath()
        let resolvedHome = homeDirectory.standardizedFileURL.resolvingSymlinksInPath()
        let inside = resolvedDir.path == resolvedHome.path
            || resolvedDir.path.hasPrefix(resolvedHome.path + "/")
        guard inside else { return .failure(.outsideHome) }

        return .success(KeygenRequest(
            directory: dirURL, filename: filename, algorithm: algorithm,
            bits: bits, passphrase: passphrase, comment: comment
        ))
    }
}
