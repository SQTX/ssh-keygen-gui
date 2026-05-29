import Foundation

public struct KeygenResult: Equatable, Sendable {
    public let privateKeyPath: String
    public let publicKeyPath: String
    public let fingerprint: String
}

public enum KeygenRunError: Error, Equatable {
    case binaryMissing
    case fileExists(String)
    case directoryCreationFailed(String)
    case sshKeygenFailed(exitCode: Int32, stderr: String)
}

public struct KeygenRunner {
    let binaryPath: String
    let fileManager: FileManager

    public init(binaryPath: String = "/usr/bin/ssh-keygen",
                fileManager: FileManager = .default) {
        self.binaryPath = binaryPath
        self.fileManager = fileManager
    }

    public func run(_ request: KeygenRequest) throws -> KeygenResult {
        guard fileManager.isExecutableFile(atPath: binaryPath) else {
            throw KeygenRunError.binaryMissing
        }
        if fileManager.fileExists(atPath: request.privateKeyURL.path) {
            throw KeygenRunError.fileExists(request.privateKeyURL.path)
        }
        if !fileManager.fileExists(atPath: request.directory.path) {
            do {
                try fileManager.createDirectory(
                    at: request.directory,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            } catch {
                throw KeygenRunError.directoryCreationFailed(request.directory.path)
            }
        }

        try runProcess(arguments: request.arguments())

        let fingerprint = readFingerprint(publicKeyPath: request.publicKeyURL.path)
        return KeygenResult(
            privateKeyPath: request.privateKeyURL.path,
            publicKeyPath: request.publicKeyURL.path,
            fingerprint: fingerprint
        )
    }

    private func runProcess(arguments: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: binaryPath)
        process.arguments = arguments
        let errPipe = Pipe()
        process.standardError = errPipe
        process.standardOutput = Pipe()
        try process.run()
        process.waitUntilExit()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        let stderr = String(data: errData, encoding: .utf8) ?? ""
        guard process.terminationStatus == 0 else {
            throw KeygenRunError.sshKeygenFailed(
                exitCode: process.terminationStatus, stderr: stderr
            )
        }
    }

    /// Runs `ssh-keygen -l -f <pub>` and returns the SHA256:... field.
    private func readFingerprint(publicKeyPath: String) -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: binaryPath)
        process.arguments = ["-l", "-f", publicKeyPath]
        let out = Pipe()
        process.standardOutput = out
        process.standardError = Pipe()
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            return ""
        }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        let text = String(data: data, encoding: .utf8) ?? ""
        // Format: "256 SHA256:abc... comment (ED25519)"
        let parts = text.split(separator: " ")
        if parts.count >= 2 { return String(parts[1]) }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
