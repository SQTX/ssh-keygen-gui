import Foundation
import SwiftUI
import AppKit
import SSHKeyGenCore

@MainActor
final class KeygenViewModel: ObservableObject {
    @Published var directory: String = "~/.ssh"
    @Published var filename: String = "id_ed25519"
    @Published var algorithm: KeyAlgorithm = .ed25519
    @Published var bits: RSABits = .b3072
    @Published var passphrase: String = ""
    @Published var confirmPassphrase: String = ""
    @Published var comment: String = ""

    @Published var statusMessage: String = ""
    @Published var isError: Bool = false
    @Published var isWorking: Bool = false

    @Published var showPublicKey: Bool = true
    @Published var publicKeyText: String = ""
    @Published var showPrivateKey: Bool = false
    @Published var privateKeyWarningPresented: Bool = false
    @Published var privateKeyText: String = ""

    @Published var keys: [KeyListEntry] = []
    @Published var keysExpanded: Bool = false
    @Published var keysError: String = ""

    @Published var keyExistsWarning: String = ""

    private let home = FileManager.default.homeDirectoryForCurrentUser

    /// Suggests a default filename when the algorithm changes and the user has
    /// not customised it away from a known default.
    func algorithmChanged() {
        if filename == "id_ed25519" || filename == "id_rsa" {
            filename = (algorithm == .rsa) ? "id_rsa" : "id_ed25519"
        }
    }

    func generate() {
        isWorking = true
        isError = false
        statusMessage = ""
        publicKeyText = ""
        privateKeyText = ""

        let result = KeygenValidator.make(
            rawDirectory: directory, filename: filename, algorithm: algorithm,
            bits: bits, passphrase: passphrase, confirmPassphrase: confirmPassphrase,
            comment: comment, homeDirectory: home
        )

        let request: KeygenRequest
        switch result {
        case .success(let req):
            request = req
        case .failure(let err):
            fail(Self.message(for: err))
            isWorking = false
            return
        }

        Task {
            do {
                let keyResult = try await Task.detached {
                    try KeygenRunner().run(request)
                }.value
                recordInRegistry(name: request.filename, comment: request.comment,
                                 fingerprint: keyResult.fingerprint)
                isError = false
                statusMessage = """
                Created:
                  \(keyResult.privateKeyPath)
                  \(keyResult.publicKeyPath)
                Fingerprint: \(keyResult.fingerprint)
                """
                publicKeyText = showPublicKey ? keyResult.publicKey : ""
                privateKeyText = showPrivateKey ? keyResult.privateKey : ""
                loadKeys()
                refreshExistenceCheck()
            } catch let err as KeygenRunError {
                fail(Self.message(for: err))
            } catch {
                fail("Unexpected error: \(error)")
            }
            isWorking = false
        }
    }

    private var sshDirectory: URL { home.appendingPathComponent(".ssh") }

    private func makeRegistry() throws -> KeyRegistry {
        let key = try KeychainKeyStore().loadOrCreateKey()
        return KeyRegistry(
            fileURL: sshDirectory.appendingPathComponent(".keyregistry.enc"),
            crypto: RegistryCrypto(key: key)
        )
    }

    /// Registry is secondary: a failure here must not hide a successful keygen.
    private func recordInRegistry(name: String, comment: String, fingerprint: String) {
        do {
            try makeRegistry().append(name: name, comment: comment, fingerprint: fingerprint)
        } catch {
            statusMessage += "\n(Warning: could not update key registry: \(error))"
        }
    }

    func loadKeys() {
        keysError = ""
        let dir = sshDirectory
        Task {
            do {
                let registry = try makeRegistry()
                let loaded = try await Task.detached {
                    try KeyListLoader(registry: registry, sshDirectory: dir).load()
                }.value
                keys = loaded
            } catch {
                keys = []
                keysError = "Could not load keys."
            }
        }
    }

    func cancelPrivateKey() {
        showPrivateKey = false
        privateKeyText = ""
    }

    func copyToClipboard(_ text: String) {
        guard !text.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    func refreshExistenceCheck() {
        let result = KeygenValidator.make(
            rawDirectory: directory, filename: filename, algorithm: algorithm,
            bits: bits, passphrase: passphrase, confirmPassphrase: passphrase,
            comment: comment, homeDirectory: home
        )
        guard case .success(let request) = result else {
            keyExistsWarning = ""
            return
        }
        if FileManager.default.fileExists(atPath: request.privateKeyURL.path) {
            keyExistsWarning = "A key named \(request.filename) already exists in this directory."
        } else {
            keyExistsWarning = ""
        }
    }

    private func fail(_ message: String) {
        isError = true
        statusMessage = message
    }

    static func message(for error: KeygenValidationError) -> String {
        switch error {
        case .emptyFilename: return "Filename is required."
        case .invalidFilename: return "Filename may only contain letters, digits, '.', '_', '-'."
        case .invalidComment: return "Comment must not contain line breaks."
        case .passphraseMismatch: return "Passphrase and confirmation do not match."
        case .outsideHome: return "Directory must be inside your home folder."
        }
    }

    static func message(for error: KeygenRunError) -> String {
        switch error {
        case .binaryMissing: return "/usr/bin/ssh-keygen not found."
        case .fileExists(let path): return "A key already exists at \(path). Choose a different name."
        case .directoryCreationFailed(let path): return "Could not create directory \(path)."
        case .sshKeygenFailed(let code, let stderr):
            return "ssh-keygen failed (exit \(code)):\n\(stderr)"
        }
    }
}
