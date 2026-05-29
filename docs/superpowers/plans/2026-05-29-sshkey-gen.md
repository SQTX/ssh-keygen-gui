# sshkey-gen Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A simple, secure macOS SwiftUI executable that is a GUI front-end for `ssh-keygen`, plus an encrypted registry of generated keys and their comments.

**Architecture:** Two SwiftPM targets. `SSHKeyGenCore` (library) holds all pure/testable logic: request validation + argument building, the `ssh-keygen` process runner, AES-GCM crypto, Keychain key storage, and the encrypted key registry. `sshkey-gen` (executable) is the SwiftUI app that wires the form to Core. Tests target Core only.

**Tech Stack:** Swift 5.9, SwiftUI, Foundation (`Process`), CryptoKit (AES-256-GCM), Security (Keychain). No third-party dependencies. No networking.

---

## File Structure

```
Package.swift
Sources/
  SSHKeyGenCore/
    KeygenRequest.swift      # model, validation, ssh-keygen arg building
    KeygenRunner.swift       # Process wrapper around /usr/bin/ssh-keygen
    RegistryCrypto.swift     # AES-256-GCM seal/open (CryptoKit)
    KeychainKeyStore.swift   # load/create 256-bit key in Keychain (Security)
    KeyRegistry.swift        # encrypted ~/.ssh/.keyregistry.enc store
  sshkey-gen/
    App.swift                # @main, window, activation policy
    KeygenViewModel.swift    # observable state + generate() flow
    KeygenForm.swift         # SwiftUI form view
Tests/
  SSHKeyGenCoreTests/
    KeygenRequestTests.swift
    KeygenRunnerTests.swift
    RegistryCryptoTests.swift
    KeyRegistryTests.swift
docs/superpowers/specs/2026-05-29-sshkey-gen-design.md   # the spec
README.md
```

---

## Task 1: Package scaffold

**Files:**
- Create: `Package.swift`
- Create: `Sources/SSHKeyGenCore/Placeholder.swift`
- Create: `Tests/SSHKeyGenCoreTests/SmokeTests.swift`

- [ ] **Step 1: Write `Package.swift`**

```swift
// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "sshkey-gen",
    platforms: [.macOS(.v13)],
    targets: [
        .target(name: "SSHKeyGenCore"),
        .executableTarget(
            name: "sshkey-gen",
            dependencies: ["SSHKeyGenCore"]
        ),
        .testTarget(
            name: "SSHKeyGenCoreTests",
            dependencies: ["SSHKeyGenCore"]
        ),
    ]
)
```

- [ ] **Step 2: Add a temporary placeholder so Core compiles**

Create `Sources/SSHKeyGenCore/Placeholder.swift`:

```swift
enum SSHKeyGenCorePlaceholder {}
```

- [ ] **Step 3: Write a smoke test**

Create `Tests/SSHKeyGenCoreTests/SmokeTests.swift`:

```swift
import XCTest
@testable import SSHKeyGenCore

final class SmokeTests: XCTestCase {
    func testTrue() {
        XCTAssertTrue(true)
    }
}
```

- [ ] **Step 4: Build and test**

Run: `swift test`
Expected: builds, 1 test passes.

> Note: the executable target has no sources yet. If `swift test` complains about the missing `sshkey-gen` target sources, create an empty `Sources/sshkey-gen/main.swift` containing `// placeholder` and delete it in Task 7 when `App.swift` is added. Prefer `swift test` over `swift build` here since the executable is built in Task 7.

- [ ] **Step 5: Commit**

```bash
git add Package.swift Sources Tests
git commit -m "chore: scaffold SwiftPM package with Core + tests"
```

---

## Task 2: KeygenRequest — model, validation, arguments

**Files:**
- Create: `Sources/SSHKeyGenCore/KeygenRequest.swift`
- Test: `Tests/SSHKeyGenCoreTests/KeygenRequestTests.swift`
- Delete: `Sources/SSHKeyGenCore/Placeholder.swift` (once this file compiles)

- [ ] **Step 1: Write the failing tests**

Create `Tests/SSHKeyGenCoreTests/KeygenRequestTests.swift`:

```swift
import XCTest
@testable import SSHKeyGenCore

final class KeygenRequestTests: XCTestCase {
    let home = URL(fileURLWithPath: "/Users/tester")

    func makeValid(
        dir: String = "/Users/tester/.ssh",
        filename: String = "id_ed25519",
        algorithm: KeyAlgorithm = .ed25519,
        bits: RSABits = .b3072,
        pass: String = "",
        confirm: String = "",
        comment: String = ""
    ) -> Result<KeygenRequest, KeygenValidationError> {
        KeygenValidator.make(
            rawDirectory: dir, filename: filename, algorithm: algorithm,
            bits: bits, passphrase: pass, confirmPassphrase: confirm,
            comment: comment, homeDirectory: home
        )
    }

    func testValidEd25519Request() throws {
        let req = try makeValid().get()
        XCTAssertEqual(req.filename, "id_ed25519")
        XCTAssertEqual(req.algorithm, .ed25519)
    }

    func testEd25519ArgumentsOmitBits() throws {
        let req = try makeValid(comment: "me@host").get()
        XCTAssertEqual(req.arguments(), [
            "-t", "ed25519",
            "-f", "/Users/tester/.ssh/id_ed25519",
            "-C", "me@host",
            "-N", "",
            "-q",
        ])
    }

    func testRSAArgumentsIncludeBits() throws {
        let req = try makeValid(filename: "id_rsa", algorithm: .rsa, bits: .b4096).get()
        XCTAssertEqual(req.arguments(), [
            "-t", "rsa",
            "-b", "4096",
            "-f", "/Users/tester/.ssh/id_rsa",
            "-N", "",
            "-q",
        ])
    }

    func testCommentOmittedWhenEmpty() throws {
        let req = try makeValid(comment: "").get()
        XCTAssertFalse(req.arguments().contains("-C"))
    }

    func testEmptyFilenameRejected() {
        XCTAssertEqual(makeValid(filename: ""), .failure(.emptyFilename))
    }

    func testBadFilenameRejected() {
        XCTAssertEqual(makeValid(filename: "id key"), .failure(.invalidFilename))
        XCTAssertEqual(makeValid(filename: "../evil"), .failure(.invalidFilename))
    }

    func testPassphraseMismatchRejected() {
        XCTAssertEqual(makeValid(pass: "a", confirm: "b"), .failure(.passphraseMismatch))
    }

    func testPathTraversalRejected() {
        XCTAssertEqual(makeValid(dir: "/Users/tester/.ssh/../../etc"), .failure(.outsideHome))
    }

    func testOutsideHomeRejected() {
        XCTAssertEqual(makeValid(dir: "/etc/ssh"), .failure(.outsideHome))
    }

    func testNestedDirInsideHomeAllowed() throws {
        let req = try makeValid(dir: "/Users/tester/.ssh/work").get()
        XCTAssertEqual(req.directory.path, "/Users/tester/.ssh/work")
    }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `swift test --filter KeygenRequestTests`
Expected: FAIL — `KeyAlgorithm` / `KeygenValidator` not defined.

- [ ] **Step 3: Write the implementation**

Create `Sources/SSHKeyGenCore/KeygenRequest.swift`:

```swift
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
    case passphraseMismatch
    case pathTraversal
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
        guard passphrase == confirmPassphrase else { return .failure(.passphraseMismatch) }

        let expanded = (rawDirectory as NSString).expandingTildeInPath
        // standardizedFileURL collapses any ".." segments; the containment
        // check below is the single source of truth for "stays inside home".
        let dirURL = URL(fileURLWithPath: expanded).standardizedFileURL
        let homeStd = homeDirectory.standardizedFileURL
        let inside = dirURL.path == homeStd.path || dirURL.path.hasPrefix(homeStd.path + "/")
        guard inside else { return .failure(.outsideHome) }

        return .success(KeygenRequest(
            directory: dirURL, filename: filename, algorithm: algorithm,
            bits: bits, passphrase: passphrase, comment: comment
        ))
    }
}
```

> Note: `standardizedFileURL` resolves `..` segments, so a traversal like `.ssh/../../etc` collapses to `/etc` and is caught by the containment check returning `.outsideHome`. We do not return `.pathTraversal` separately; the containment check is the single source of truth. (The `.pathTraversal` case stays in the enum for API clarity but is unused — that is acceptable.)

- [ ] **Step 4: Delete the placeholder**

```bash
rm Sources/SSHKeyGenCore/Placeholder.swift
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `swift test --filter KeygenRequestTests`
Expected: PASS (all cases).

- [ ] **Step 6: Commit**

```bash
git add Sources/SSHKeyGenCore/KeygenRequest.swift Tests/SSHKeyGenCoreTests/KeygenRequestTests.swift
git rm Sources/SSHKeyGenCore/Placeholder.swift
git commit -m "feat: add KeygenRequest validation and argument building"
```

---

## Task 3: KeygenRunner — Process wrapper

**Files:**
- Create: `Sources/SSHKeyGenCore/KeygenRunner.swift`
- Test: `Tests/SSHKeyGenCoreTests/KeygenRunnerTests.swift`

- [ ] **Step 1: Write the failing tests**

Create `Tests/SSHKeyGenCoreTests/KeygenRunnerTests.swift`:

```swift
import XCTest
@testable import SSHKeyGenCore

final class KeygenRunnerTests: XCTestCase {
    var tmp: URL!

    override func setUpWithError() throws {
        tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("sshkeygen-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tmp)
    }

    func request(filename: String = "id_ed25519") -> KeygenRequest {
        KeygenRequest(
            directory: tmp, filename: filename, algorithm: .ed25519,
            bits: .b3072, passphrase: "", comment: "test@unit"
        )
    }

    func testGeneratesKeyPairAndFingerprint() throws {
        let runner = KeygenRunner()
        let result = try runner.run(request())

        XCTAssertTrue(FileManager.default.fileExists(atPath: result.privateKeyPath))
        XCTAssertTrue(FileManager.default.fileExists(atPath: result.publicKeyPath))
        XCTAssertTrue(result.fingerprint.hasPrefix("SHA256:"))
    }

    func testPrivateKeyHasMode600() throws {
        let runner = KeygenRunner()
        let result = try runner.run(request())
        let attrs = try FileManager.default.attributesOfItem(atPath: result.privateKeyPath)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.int16Value
        XCTAssertEqual(perms, 0o600)
    }

    func testCreatesMissingNestedDirWith700() throws {
        let nested = tmp.appendingPathComponent("deep/nested")
        let req = KeygenRequest(
            directory: nested, filename: "id_ed25519", algorithm: .ed25519,
            bits: .b3072, passphrase: "", comment: ""
        )
        _ = try KeygenRunner().run(req)
        let attrs = try FileManager.default.attributesOfItem(atPath: nested.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.int16Value
        XCTAssertEqual(perms, 0o700)
    }

    func testOverwriteProtection() throws {
        let runner = KeygenRunner()
        _ = try runner.run(request())
        XCTAssertThrowsError(try runner.run(request())) { error in
            guard case KeygenRunError.fileExists = error else {
                return XCTFail("expected fileExists, got \(error)")
            }
        }
    }

    func testBinaryMissing() {
        let runner = KeygenRunner(binaryPath: "/nonexistent/ssh-keygen")
        XCTAssertThrowsError(try runner.run(request())) { error in
            XCTAssertEqual(error as? KeygenRunError, .binaryMissing)
        }
    }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `swift test --filter KeygenRunnerTests`
Expected: FAIL — `KeygenRunner` not defined.

- [ ] **Step 3: Write the implementation**

Create `Sources/SSHKeyGenCore/KeygenRunner.swift`:

```swift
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

        let stderr = try runProcess(arguments: request.arguments())
        // stderr.exitCode already checked inside runProcess; if it returns, success.
        _ = stderr

        let fingerprint = readFingerprint(publicKeyPath: request.publicKeyURL.path)
        return KeygenResult(
            privateKeyPath: request.privateKeyURL.path,
            publicKeyPath: request.publicKeyURL.path,
            fingerprint: fingerprint
        )
    }

    @discardableResult
    private func runProcess(arguments: [String]) throws -> String {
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
        return stderr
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `swift test --filter KeygenRunnerTests`
Expected: PASS. (Uses the real `/usr/bin/ssh-keygen`, present on macOS.)

- [ ] **Step 5: Commit**

```bash
git add Sources/SSHKeyGenCore/KeygenRunner.swift Tests/SSHKeyGenCoreTests/KeygenRunnerTests.swift
git commit -m "feat: add KeygenRunner around ssh-keygen with overwrite protection"
```

---

## Task 4: RegistryCrypto — AES-256-GCM

**Files:**
- Create: `Sources/SSHKeyGenCore/RegistryCrypto.swift`
- Test: `Tests/SSHKeyGenCoreTests/RegistryCryptoTests.swift`

- [ ] **Step 1: Write the failing tests**

Create `Tests/SSHKeyGenCoreTests/RegistryCryptoTests.swift`:

```swift
import XCTest
import CryptoKit
@testable import SSHKeyGenCore

final class RegistryCryptoTests: XCTestCase {
    func testSealOpenRoundTrip() throws {
        let crypto = RegistryCrypto(key: SymmetricKey(size: .bits256))
        let plaintext = Data("id_ed25519: work\nid_rsa: backup".utf8)
        let sealed = try crypto.seal(plaintext)
        XCTAssertNotEqual(sealed, plaintext)
        let opened = try crypto.open(sealed)
        XCTAssertEqual(opened, plaintext)
    }

    func testOpenTamperedDataThrows() throws {
        let crypto = RegistryCrypto(key: SymmetricKey(size: .bits256))
        var sealed = try crypto.seal(Data("secret".utf8))
        sealed[sealed.count - 1] ^= 0xFF // flip a tag byte
        XCTAssertThrowsError(try crypto.open(sealed)) { error in
            XCTAssertEqual(error as? RegistryCryptoError, .decryptionFailed)
        }
    }

    func testWrongKeyThrows() throws {
        let sealed = try RegistryCrypto(key: SymmetricKey(size: .bits256))
            .seal(Data("secret".utf8))
        let other = RegistryCrypto(key: SymmetricKey(size: .bits256))
        XCTAssertThrowsError(try other.open(sealed)) { error in
            XCTAssertEqual(error as? RegistryCryptoError, .decryptionFailed)
        }
    }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `swift test --filter RegistryCryptoTests`
Expected: FAIL — `RegistryCrypto` not defined.

- [ ] **Step 3: Write the implementation**

Create `Sources/SSHKeyGenCore/RegistryCrypto.swift`:

```swift
import Foundation
import CryptoKit

public enum RegistryCryptoError: Error, Equatable {
    case sealFailed
    case decryptionFailed
}

public struct RegistryCrypto {
    private let key: SymmetricKey

    public init(key: SymmetricKey) {
        self.key = key
    }

    public func seal(_ plaintext: Data) throws -> Data {
        do {
            let box = try AES.GCM.seal(plaintext, using: key)
            guard let combined = box.combined else { throw RegistryCryptoError.sealFailed }
            return combined
        } catch let e as RegistryCryptoError {
            throw e
        } catch {
            throw RegistryCryptoError.sealFailed
        }
    }

    public func open(_ data: Data) throws -> Data {
        do {
            let box = try AES.GCM.SealedBox(combined: data)
            return try AES.GCM.open(box, using: key)
        } catch {
            throw RegistryCryptoError.decryptionFailed
        }
    }
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `swift test --filter RegistryCryptoTests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add Sources/SSHKeyGenCore/RegistryCrypto.swift Tests/SSHKeyGenCoreTests/RegistryCryptoTests.swift
git commit -m "feat: add AES-256-GCM registry crypto"
```

---

## Task 5: KeychainKeyStore — Keychain-backed key

**Files:**
- Create: `Sources/SSHKeyGenCore/KeychainKeyStore.swift`

> No automated test: the SwiftPM test binary is unsigned and Keychain access from a CLI test process is unreliable (may prompt or return `errSecMissingEntitlement`). Verify manually via the running app in Task 8. Keep this type tiny and obviously correct.

- [ ] **Step 1: Write the implementation**

Create `Sources/SSHKeyGenCore/KeychainKeyStore.swift`:

```swift
import Foundation
import CryptoKit
import Security

public enum KeychainError: Error, Equatable {
    case unexpectedStatus(OSStatus)
}

public struct KeychainKeyStore {
    private let service: String
    private let account: String

    public init(service: String = "com.sshkey-gen.registry",
                account: String = "registry-key") {
        self.service = service
        self.account = account
    }

    /// Returns the existing 256-bit key, or creates and stores a new one.
    public func loadOrCreateKey() throws -> SymmetricKey {
        if let existing = try loadKey() {
            return existing
        }
        let key = SymmetricKey(size: .bits256)
        try saveKey(key)
        return key
    }

    private func loadKey() throws -> SymmetricKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw KeychainError.unexpectedStatus(status)
        }
        return SymmetricKey(data: data)
    }

    private func saveKey(_ key: SymmetricKey) throws {
        let data = key.withUnsafeBytes { Data($0) }
        let attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlocked,
            kSecValueData as String: data,
        ]
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }
}
```

- [ ] **Step 2: Build to verify it compiles**

Run: `swift build --target SSHKeyGenCore`
Expected: builds with no errors.

- [ ] **Step 3: Commit**

```bash
git add Sources/SSHKeyGenCore/KeychainKeyStore.swift
git commit -m "feat: add Keychain-backed registry key store"
```

---

## Task 6: KeyRegistry — encrypted store

**Files:**
- Create: `Sources/SSHKeyGenCore/KeyRegistry.swift`
- Test: `Tests/SSHKeyGenCoreTests/KeyRegistryTests.swift`

- [ ] **Step 1: Write the failing tests**

Create `Tests/SSHKeyGenCoreTests/KeyRegistryTests.swift`:

```swift
import XCTest
import CryptoKit
@testable import SSHKeyGenCore

final class KeyRegistryTests: XCTestCase {
    var tmp: URL!
    var fileURL: URL!
    var crypto: RegistryCrypto!

    override func setUpWithError() throws {
        tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("registry-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        fileURL = tmp.appendingPathComponent(".keyregistry.enc")
        crypto = RegistryCrypto(key: SymmetricKey(size: .bits256))
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tmp)
    }

    func makeRegistry() -> KeyRegistry {
        KeyRegistry(fileURL: fileURL, crypto: crypto)
    }

    func testLoadMissingFileReturnsEmpty() throws {
        XCTAssertEqual(try makeRegistry().load(), [])
    }

    func testEnsureExistsCreatesEncryptedFile() throws {
        let reg = makeRegistry()
        try reg.ensureExists()
        XCTAssertTrue(FileManager.default.fileExists(atPath: fileURL.path))
        // File must not be plaintext.
        let raw = try Data(contentsOf: fileURL)
        XCTAssertFalse(String(data: raw, encoding: .utf8)?.contains(":") ?? false)
    }

    func testAppendAndReloadRoundTrip() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "work laptop")
        try reg.append(name: "id_rsa_backup", comment: "offsite backup")
        let entries = try reg.load()
        XCTAssertEqual(entries, [
            KeyEntry(name: "id_ed25519", comment: "work laptop"),
            KeyEntry(name: "id_rsa_backup", comment: "offsite backup"),
        ])
    }

    func testEmptyCommentRoundTrips() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "")
        XCTAssertEqual(try reg.load(), [KeyEntry(name: "id_ed25519", comment: "")])
    }

    func testFileHasMode600() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "x")
        let attrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.int16Value
        XCTAssertEqual(perms, 0o600)
    }

    func testCommentWithColonRoundTrips() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "host: prod-01")
        XCTAssertEqual(try reg.load(), [KeyEntry(name: "id_ed25519", comment: "host: prod-01")])
    }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `swift test --filter KeyRegistryTests`
Expected: FAIL — `KeyRegistry` / `KeyEntry` not defined.

- [ ] **Step 3: Write the implementation**

Create `Sources/SSHKeyGenCore/KeyRegistry.swift`:

```swift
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
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `swift test --filter KeyRegistryTests`
Expected: PASS.

- [ ] **Step 5: Run the full Core suite**

Run: `swift test`
Expected: all tests across all files PASS.

- [ ] **Step 6: Commit**

```bash
git add Sources/SSHKeyGenCore/KeyRegistry.swift Tests/SSHKeyGenCoreTests/KeyRegistryTests.swift
git commit -m "feat: add encrypted key registry"
```

---

## Task 7: SwiftUI app shell

**Files:**
- Create: `Sources/sshkey-gen/App.swift`
- Delete: `Sources/sshkey-gen/main.swift` (if created as placeholder in Task 1)

> UI is not unit-tested; verification is build + manual smoke test in Task 8.

- [ ] **Step 1: Write the app entry point**

Create `Sources/sshkey-gen/App.swift`:

```swift
import SwiftUI
import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Bare SPM executables launch as accessory apps; promote to a normal
        // foreground GUI app so the window appears and gains focus.
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }
}

@main
struct SSHKeyGenApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate

    var body: some Scene {
        WindowGroup("SSH Key Generator") {
            KeygenForm()
                .frame(minWidth: 480, minHeight: 540)
        }
        .windowResizability(.contentSize)
    }
}
```

- [ ] **Step 2: Remove the Task 1 placeholder if present**

```bash
rm -f Sources/sshkey-gen/main.swift
```

- [ ] **Step 3: Verify it compiles**

Run: `swift build`
Expected: build fails — `KeygenForm` not defined yet. This is expected; Task 8 adds it. (Do not commit a broken build; proceed directly to Task 8 and commit together.)

---

## Task 8: ViewModel + Form + wiring

**Files:**
- Create: `Sources/sshkey-gen/KeygenViewModel.swift`
- Create: `Sources/sshkey-gen/KeygenForm.swift`
- Create: `README.md`

- [ ] **Step 1: Write the view model**

Create `Sources/sshkey-gen/KeygenViewModel.swift`:

```swift
import Foundation
import SwiftUI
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

    private let home = FileManager.default.homeDirectoryForCurrentUser
    private let runner = KeygenRunner()

    /// Suggests a default filename when the algorithm changes and the user has
    /// not customised it away from a known default.
    func algorithmChanged() {
        if filename == "id_ed25519" || filename == "id_rsa" {
            filename = (algorithm == .rsa) ? "id_rsa" : "id_ed25519"
        }
    }

    func generate() {
        isWorking = true
        statusMessage = ""
        defer { isWorking = false }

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
            return
        }

        do {
            let keyResult = try runner.run(request)
            recordInRegistry(name: request.filename, comment: request.comment)
            isError = false
            statusMessage = """
            Created:
              \(keyResult.privateKeyPath)
              \(keyResult.publicKeyPath)
            Fingerprint: \(keyResult.fingerprint)
            """
        } catch let err as KeygenRunError {
            fail(Self.message(for: err))
        } catch {
            fail("Unexpected error: \(error)")
        }
    }

    /// Registry is secondary: a failure here must not hide a successful keygen.
    private func recordInRegistry(name: String, comment: String) {
        do {
            let key = try KeychainKeyStore().loadOrCreateKey()
            let registry = KeyRegistry(
                fileURL: home.appendingPathComponent(".ssh/.keyregistry.enc"),
                crypto: RegistryCrypto(key: key)
            )
            try registry.append(name: name, comment: comment)
        } catch {
            // Append a non-fatal warning to the success message.
            statusMessage += "\n(Warning: could not update key registry: \(error))"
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
        case .passphraseMismatch: return "Passphrase and confirmation do not match."
        case .pathTraversal: return "Path contains an illegal '..' segment."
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
```

- [ ] **Step 2: Write the form view**

Create `Sources/sshkey-gen/KeygenForm.swift`:

```swift
import SwiftUI
import SSHKeyGenCore

struct KeygenForm: View {
    @StateObject private var vm = KeygenViewModel()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("SSH Key Generator")
                .font(.title2).bold()

            Form {
                TextField("Directory", text: $vm.directory)
                TextField("Filename", text: $vm.filename)

                Picker("Algorithm", selection: $vm.algorithm) {
                    Text("ed25519").tag(KeyAlgorithm.ed25519)
                    Text("rsa").tag(KeyAlgorithm.rsa)
                }
                .onChange(of: vm.algorithm) { _ in vm.algorithmChanged() }

                if vm.algorithm == .rsa {
                    Picker("Bits", selection: $vm.bits) {
                        Text("2048").tag(RSABits.b2048)
                        Text("3072").tag(RSABits.b3072)
                        Text("4096").tag(RSABits.b4096)
                    }
                }

                SecureField("Passphrase", text: $vm.passphrase)
                SecureField("Confirm passphrase", text: $vm.confirmPassphrase)
                TextField("Comment", text: $vm.comment)
            }

            HStack {
                Button(action: { vm.generate() }) {
                    Text(vm.isWorking ? "Generating…" : "Generate")
                }
                .keyboardShortcut(.defaultAction)
                .disabled(vm.isWorking)
                Spacer()
            }

            if !vm.statusMessage.isEmpty {
                ScrollView {
                    Text(vm.statusMessage)
                        .font(.system(.callout, design: .monospaced))
                        .foregroundColor(vm.isError ? .red : .primary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 160)
            }

            Spacer()
        }
        .padding(20)
    }
}
```

- [ ] **Step 3: Build the whole package**

Run: `swift build`
Expected: builds with no errors.

- [ ] **Step 4: Run the app and smoke test**

Run: `swift run sshkey-gen`
Expected: a window titled "SSH Key Generator" appears and gains focus. Manually verify:
1. Default directory `~/.ssh`, filename `id_ed25519`.
2. Switching Algorithm to `rsa` reveals the Bits picker and changes filename to `id_rsa`.
3. Generate with a fresh filename → success message with two paths + `SHA256:` fingerprint.
4. Generate again with the same filename → red "A key already exists" message.
5. `cat ~/.ssh/.keyregistry.enc` shows binary (not plaintext).
6. Keychain item created (Keychain Access → search "com.sshkey-gen.registry"), confirming the registry write path works end to end.

> Clean up test keys afterward: `rm ~/.ssh/id_ed25519 ~/.ssh/id_ed25519.pub` (and any `id_rsa*` you created).

- [ ] **Step 5: Write README**

Create `README.md`:

````markdown
# sshkey-gen

A small, secure macOS GUI front-end for `ssh-keygen`, written in Swift/SwiftUI.
No networking. No third-party dependencies.

## Requirements

- macOS 13+
- Xcode command-line tools (`swift`)

## Build & run

```bash
swift build -c release
swift run sshkey-gen
```

## Features

- Generates ed25519 or RSA (2048/3072/4096) keys via the system `ssh-keygen`.
- Choose target directory (default `~/.ssh`, nested dirs created with mode 700),
  filename, passphrase, and comment.
- Refuses to overwrite an existing key.
- Maintains an encrypted registry of generated keys and their comments at
  `~/.ssh/.keyregistry.enc` (AES-256-GCM; key stored in the macOS Keychain).

## Security notes

- The passphrase is passed to `ssh-keygen` via `-N`, briefly visible in the
  local process table. This is an accepted trade-off for a single-user machine.
- The registry is never written in plaintext; its encryption key lives only in
  the Keychain (accessible when unlocked).
````

- [ ] **Step 6: Commit**

```bash
git add Sources/sshkey-gen README.md
git commit -m "feat: add SwiftUI form, view model wiring, and README"
```

---

## Task 9: Final verification

- [ ] **Step 1: Full clean build + test**

Run: `swift build && swift test`
Expected: build succeeds; all Core tests pass.

- [ ] **Step 2: Release build**

Run: `swift build -c release`
Expected: succeeds.

- [ ] **Step 3: Commit any final fixes (if needed)**

```bash
git add -A
git commit -m "chore: final build/test verification"
```
