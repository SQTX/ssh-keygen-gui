import Foundation

public struct KeygenResult: Equatable, Sendable {
    public let privateKeyPath: String
    public let publicKeyPath: String
    public let fingerprint: String
    public let publicKey: String
    public let privateKey: String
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

        let fingerprint = Fingerprinter(binaryPath: binaryPath, fileManager: fileManager)
            .fingerprint(ofPublicKeyAt: request.publicKeyURL.path) ?? ""
        let publicKey = (try? String(contentsOf: request.publicKeyURL, encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let privateKey = (try? String(contentsOf: request.privateKeyURL, encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return KeygenResult(
            privateKeyPath: request.privateKeyURL.path,
            publicKeyPath: request.publicKeyURL.path,
            fingerprint: fingerprint,
            publicKey: publicKey,
            privateKey: privateKey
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

}
