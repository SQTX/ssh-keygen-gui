import Foundation

/// Reads an SSH public-key fingerprint via `ssh-keygen -l -f`.
public struct Fingerprinter {
    private let binaryPath: String
    private let fileManager: FileManager

    public init(binaryPath: String = "/usr/bin/ssh-keygen",
                fileManager: FileManager = .default) {
        self.binaryPath = binaryPath
        self.fileManager = fileManager
    }

    /// Returns the full `SHA256:...` fingerprint, or nil if the file is missing
    /// or the command fails.
    public func fingerprint(ofPublicKeyAt path: String) -> String? {
        guard fileManager.fileExists(atPath: path) else { return nil }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: binaryPath)
        process.arguments = ["-l", "-f", path]
        let out = Pipe()
        process.standardOutput = out
        process.standardError = Pipe()
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            return nil
        }
        guard process.terminationStatus == 0 else { return nil }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        let text = String(data: data, encoding: .utf8) ?? ""
        // Format: "256 SHA256:abc... comment (ED25519)"
        let parts = text.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        return String(parts[1])
    }
}
