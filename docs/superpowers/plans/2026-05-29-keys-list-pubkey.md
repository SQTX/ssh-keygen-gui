# Keys List + Public-Key Display + Existence Check — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Add a saved-keys side panel, an optional public-key display after generation, and a live "key already exists" warning to the existing sshkey-gen app.

**Architecture:** Extend `SSHKeyGenCore` with a `Fingerprinter` (reused by `KeygenRunner`), a `publicKey` field on `KeygenResult`, and a `KeyListLoader`/`KeyListEntry` for the panel. Wire new state into `KeygenViewModel` and `KeygenForm`. Private key is never displayed.

**Tech Stack:** Swift 5.9 (tools-version), SwiftUI, Foundation, CryptoKit, Security. No new dependencies. No networking.

---

## Existing code reference (already implemented, do not rewrite)

- `KeygenRequest` / `KeygenValidator.make(rawDirectory:filename:algorithm:bits:passphrase:confirmPassphrase:comment:homeDirectory:) -> Result<KeygenRequest, KeygenValidationError>`; `KeygenRequest` has `.privateKeyURL`, `.publicKeyURL`, `.arguments()`.
- `KeygenRunner(binaryPath:fileManager:)` with `run(_:) throws -> KeygenResult`; private `readFingerprint(publicKeyPath:)`.
- `KeygenResult { privateKeyPath, publicKeyPath, fingerprint }` (Equatable, Sendable).
- `KeyRegistry(fileURL:crypto:fileManager:)` with `load() throws -> [KeyEntry]`, `append(name:comment:)`, `ensureExists()`; `KeyEntry { name, comment }`.
- `RegistryCrypto(key:)`, `KeychainKeyStore().loadOrCreateKey()`.
- UI: `KeygenViewModel` (`@MainActor ObservableObject`) with `directory, filename, algorithm, bits, passphrase, confirmPassphrase, comment, statusMessage, isError, isWorking`, `generate()`, `algorithmChanged()`, `recordInRegistry`, static `message(for:)` x2. `KeygenForm` SwiftUI view.

---

## Task 1: Extract Fingerprinter (refactor, keep behaviour)

**Files:**
- Create: `Sources/SSHKeyGenCore/Fingerprinter.swift`
- Modify: `Sources/SSHKeyGenCore/KeygenRunner.swift`
- Test: `Tests/SSHKeyGenCoreTests/FingerprinterTests.swift`

- [ ] **Step 1: Write the failing test**

Create `Tests/SSHKeyGenCoreTests/FingerprinterTests.swift`:

```swift
import XCTest
@testable import SSHKeyGenCore

final class FingerprinterTests: XCTestCase {
    var tmp: URL!

    override func setUpWithError() throws {
        tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("fp-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tmp)
    }

    func testFingerprintOfGeneratedKey() throws {
        // Generate a real key to fingerprint.
        let req = KeygenRequest(
            directory: tmp, filename: "id_ed25519", algorithm: .ed25519,
            bits: .b3072, passphrase: "", comment: "fp@test"
        )
        _ = try KeygenRunner().run(req)

        let fp = Fingerprinter().fingerprint(ofPublicKeyAt: req.publicKeyURL.path)
        XCTAssertNotNil(fp)
        XCTAssertTrue(fp!.hasPrefix("SHA256:"))
    }

    func testMissingFileReturnsNil() {
        let fp = Fingerprinter().fingerprint(ofPublicKeyAt: tmp.appendingPathComponent("nope.pub").path)
        XCTAssertNil(fp)
    }
}
```

- [ ] **Step 2: Run test, verify it fails**

Run: `swift test --filter FingerprinterTests`
Expected: FAIL — `Fingerprinter` not defined.

- [ ] **Step 3: Create Fingerprinter**

Create `Sources/SSHKeyGenCore/Fingerprinter.swift`:

```swift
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
```

- [ ] **Step 4: Refactor KeygenRunner to use Fingerprinter**

In `Sources/SSHKeyGenCore/KeygenRunner.swift`, remove the private `readFingerprint(publicKeyPath:)` method and replace its call site. The `run` method's fingerprint line becomes:

```swift
        let fingerprint = Fingerprinter(binaryPath: binaryPath, fileManager: fileManager)
            .fingerprint(ofPublicKeyAt: request.publicKeyURL.path) ?? ""
```

Delete the entire `private func readFingerprint(publicKeyPath:) -> String { ... }` method.

- [ ] **Step 5: Run tests**

Run: `swift test`
Expected: PASS — `FingerprinterTests` (2) plus all existing tests (27) green. Total 29.

- [ ] **Step 6: Commit**

```bash
git add Sources/SSHKeyGenCore/Fingerprinter.swift Sources/SSHKeyGenCore/KeygenRunner.swift Tests/SSHKeyGenCoreTests/FingerprinterTests.swift
git commit -m "refactor: extract Fingerprinter, reuse in KeygenRunner"
```

---

## Task 2: Add publicKey to KeygenResult

**Files:**
- Modify: `Sources/SSHKeyGenCore/KeygenRunner.swift`
- Test: `Tests/SSHKeyGenCoreTests/KeygenRunnerTests.swift`

- [ ] **Step 1: Add a failing test**

Append this test to `Tests/SSHKeyGenCoreTests/KeygenRunnerTests.swift` (inside the existing `final class KeygenRunnerTests`):

```swift
    func testResultIncludesPublicKeyContents() throws {
        let result = try KeygenRunner().run(request())
        XCTAssertTrue(result.publicKey.hasPrefix("ssh-ed25519 "))
        XCTAssertTrue(result.publicKey.contains("test@unit"))
    }
```

- [ ] **Step 2: Run test, verify it fails**

Run: `swift test --filter KeygenRunnerTests`
Expected: FAIL — `KeygenResult` has no member `publicKey`.

- [ ] **Step 3: Add the field and populate it**

In `Sources/SSHKeyGenCore/KeygenRunner.swift`, update `KeygenResult`:

```swift
public struct KeygenResult: Equatable, Sendable {
    public let privateKeyPath: String
    public let publicKeyPath: String
    public let fingerprint: String
    public let publicKey: String
}
```

In `run(_:)`, after computing `fingerprint`, read the public key contents and pass them to the result:

```swift
        let fingerprint = Fingerprinter(binaryPath: binaryPath, fileManager: fileManager)
            .fingerprint(ofPublicKeyAt: request.publicKeyURL.path) ?? ""
        let publicKey = (try? String(contentsOf: request.publicKeyURL, encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return KeygenResult(
            privateKeyPath: request.privateKeyURL.path,
            publicKeyPath: request.publicKeyURL.path,
            fingerprint: fingerprint,
            publicKey: publicKey
        )
```

- [ ] **Step 4: Run tests**

Run: `swift test`
Expected: PASS — all green (30 tests).

- [ ] **Step 5: Commit**

```bash
git add Sources/SSHKeyGenCore/KeygenRunner.swift Tests/SSHKeyGenCoreTests/KeygenRunnerTests.swift
git commit -m "feat: include public key contents in KeygenResult"
```

---

## Task 3: KeyListEntry + KeyListLoader

**Files:**
- Create: `Sources/SSHKeyGenCore/KeyListLoader.swift`
- Test: `Tests/SSHKeyGenCoreTests/KeyListLoaderTests.swift`

- [ ] **Step 1: Write the failing tests**

Create `Tests/SSHKeyGenCoreTests/KeyListLoaderTests.swift`:

```swift
import XCTest
import CryptoKit
@testable import SSHKeyGenCore

final class KeyListLoaderTests: XCTestCase {
    var tmp: URL!
    var registryURL: URL!
    var crypto: RegistryCrypto!

    override func setUpWithError() throws {
        tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("kll-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        registryURL = tmp.appendingPathComponent(".keyregistry.enc")
        crypto = RegistryCrypto(key: SymmetricKey(size: .bits256))
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tmp)
    }

    func makeLoader(fingerprint: @escaping (String) -> String?) -> KeyListLoader {
        let registry = KeyRegistry(fileURL: registryURL, crypto: crypto)
        return KeyListLoader(registry: registry, sshDirectory: tmp, fingerprintProvider: fingerprint)
    }

    func testMapsNameCommentAndSuffix() throws {
        let registry = KeyRegistry(fileURL: registryURL, crypto: crypto)
        try registry.append(name: "id_ed25519", comment: "work")
        try registry.append(name: "id_rsa", comment: "backup")

        let loader = makeLoader { _ in "SHA256:longhashEND9" }
        let entries = try loader.load()

        XCTAssertEqual(entries.count, 2)
        XCTAssertEqual(entries[0], KeyListEntry(name: "id_ed25519", comment: "work", fingerprintSuffix: "END9"))
        XCTAssertEqual(entries[1], KeyListEntry(name: "id_rsa", comment: "backup", fingerprintSuffix: "END9"))
    }

    func testNilFingerprintGivesNilSuffix() throws {
        let registry = KeyRegistry(fileURL: registryURL, crypto: crypto)
        try registry.append(name: "id_ed25519", comment: "x")

        let loader = makeLoader { _ in nil }
        let entries = try loader.load()
        XCTAssertEqual(entries[0].fingerprintSuffix, nil)
    }

    func testEmptyRegistryReturnsEmpty() throws {
        let loader = makeLoader { _ in "SHA256:zzzz" }
        XCTAssertEqual(try loader.load(), [])
    }

    func testFingerprintProviderReceivesPubPath() throws {
        let registry = KeyRegistry(fileURL: registryURL, crypto: crypto)
        try registry.append(name: "id_ed25519", comment: "x")

        var seenPath = ""
        let loader = makeLoader { path in seenPath = path; return "SHA256:abcd" }
        _ = try loader.load()
        XCTAssertEqual(seenPath, tmp.appendingPathComponent("id_ed25519.pub").path)
    }
}
```

- [ ] **Step 2: Run tests, verify they fail**

Run: `swift test --filter KeyListLoaderTests`
Expected: FAIL — `KeyListEntry` / `KeyListLoader` not defined.

- [ ] **Step 3: Implement**

Create `Sources/SSHKeyGenCore/KeyListLoader.swift`:

```swift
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
```

- [ ] **Step 4: Run tests**

Run: `swift test`
Expected: PASS — all green (34 tests).

- [ ] **Step 5: Commit**

```bash
git add Sources/SSHKeyGenCore/KeyListLoader.swift Tests/SSHKeyGenCoreTests/KeyListLoaderTests.swift
git commit -m "feat: add KeyListLoader for saved-keys panel"
```

---

## Task 4: ViewModel state for the three features

**Files:**
- Modify: `Sources/sshkey-gen/KeygenViewModel.swift`

> UI logic; not unit-tested. Verified by build + manual smoke test in Task 6.

- [ ] **Step 1: Add published state**

In `Sources/sshkey-gen/KeygenViewModel.swift`, add these `@Published` properties to `KeygenViewModel` (after the existing `isWorking`):

```swift
    @Published var showPublicKey: Bool = true
    @Published var publicKeyText: String = ""

    @Published var keys: [KeyListEntry] = []
    @Published var keysExpanded: Bool = false
    @Published var keysError: String = ""

    @Published var keyExistsWarning: String = ""
```

- [ ] **Step 2: Build a shared SSH-directory + registry helper**

Add these private helpers to `KeygenViewModel` (the registry/loader both live under the user's real `~/.ssh`):

```swift
    private var sshDirectory: URL { home.appendingPathComponent(".ssh") }

    private func makeRegistry() throws -> KeyRegistry {
        let key = try KeychainKeyStore().loadOrCreateKey()
        return KeyRegistry(
            fileURL: sshDirectory.appendingPathComponent(".keyregistry.enc"),
            crypto: RegistryCrypto(key: key)
        )
    }
```

Then refactor the existing `recordInRegistry` to reuse `makeRegistry()`:

```swift
    private func recordInRegistry(name: String, comment: String) {
        do {
            try makeRegistry().append(name: name, comment: comment)
        } catch {
            statusMessage += "\n(Warning: could not update key registry: \(error))"
        }
    }
```

- [ ] **Step 3: Add loadKeys() and refreshExistenceCheck()**

Add to `KeygenViewModel`:

```swift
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
```

> Note: `refreshExistenceCheck` passes `confirmPassphrase: passphrase` so the
> confirm-mismatch never blocks the existence check (we only need a valid path).

- [ ] **Step 4: Update generate() to set publicKeyText and refresh the list**

In `generate()`, inside the `Task` success branch, AFTER `recordInRegistry(...)` and setting `statusMessage`, add:

```swift
                publicKeyText = showPublicKey ? keyResult.publicKey : ""
                loadKeys()
                refreshExistenceCheck()
```

And at the START of `generate()` (right after `statusMessage = ""`), clear the old public key:

```swift
        publicKeyText = ""
```

- [ ] **Step 5: Build**

Run: `swift build`
Expected: builds with no errors.

- [ ] **Step 6: Commit**

```bash
git add Sources/sshkey-gen/KeygenViewModel.swift
git commit -m "feat: view-model state for keys list, public-key display, existence check"
```

---

## Task 5: Form UI for the three features

**Files:**
- Modify: `Sources/sshkey-gen/KeygenForm.swift`

- [ ] **Step 1: Replace the body with the extended layout**

Replace the entire `var body: some View { ... }` in `Sources/sshkey-gen/KeygenForm.swift` with:

```swift
    var body: some View {
        HStack(alignment: .top, spacing: 16) {
            formColumn
            savedKeysPanel
        }
        .padding(20)
        .onAppear { vm.refreshExistenceCheck() }
    }

    private var formColumn: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("SSH Key Generator")
                .font(.title2).bold()

            Form {
                TextField("Directory", text: $vm.directory)
                    .onChange(of: vm.directory) { _ in vm.refreshExistenceCheck() }
                TextField("Filename", text: $vm.filename)
                    .onChange(of: vm.filename) { _ in vm.refreshExistenceCheck() }

                Picker("Algorithm", selection: $vm.algorithm) {
                    Text("ed25519").tag(KeyAlgorithm.ed25519)
                    Text("rsa").tag(KeyAlgorithm.rsa)
                }
                .onChange(of: vm.algorithm) { _ in
                    vm.algorithmChanged()
                    vm.refreshExistenceCheck()
                }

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
                Toggle("Show public key after generation", isOn: $vm.showPublicKey)
            }

            if !vm.keyExistsWarning.isEmpty {
                Text(vm.keyExistsWarning)
                    .font(.callout)
                    .foregroundColor(.orange)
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
                .frame(maxHeight: 120)
            }

            if !vm.publicKeyText.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Public key").font(.headline)
                    ScrollView {
                        Text(vm.publicKeyText)
                            .font(.system(.callout, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(maxHeight: 80)
                }
            }

            Spacer()
        }
        .frame(minWidth: 460)
    }

    private var savedKeysPanel: some View {
        DisclosureGroup(isExpanded: $vm.keysExpanded) {
            VStack(alignment: .leading, spacing: 8) {
                Button("Refresh") { vm.loadKeys() }

                if !vm.keysError.isEmpty {
                    Text(vm.keysError).foregroundColor(.red).font(.callout)
                } else if vm.keys.isEmpty {
                    Text("No saved keys.").foregroundColor(.secondary).font(.callout)
                } else {
                    ForEach(vm.keys, id: \.name) { entry in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(entry.name).font(.callout).bold()
                            Text(entry.comment.isEmpty ? "(no comment)" : entry.comment)
                                .font(.caption).foregroundColor(.secondary)
                            Text("…\(entry.fingerprintSuffix ?? "—")")
                                .font(.system(.caption, design: .monospaced))
                                .foregroundColor(.secondary)
                        }
                        Divider()
                    }
                }
            }
            .padding(.top, 6)
        } label: {
            Text("Saved keys").font(.headline)
        }
        .frame(width: 220, alignment: .leading)
        .onChange(of: vm.keysExpanded) { expanded in
            if expanded { vm.loadKeys() }
        }
    }
```

- [ ] **Step 2: Build**

Run: `swift build`
Expected: builds with no errors. If the single-parameter `.onChange(of:) { _ in }` form is rejected by the toolchain, that means two-parameter form is required — adapt minimally (e.g. `.onChange(of: vm.directory) { _, _ in vm.refreshExistenceCheck() }`) and note it. Do not redesign.

- [ ] **Step 3: Non-interactive launch smoke test**

```bash
( swift run sshkey-gen >/tmp/sshkeygen-run2.log 2>&1 & echo $! >/tmp/sshkeygen2.pid ; sleep 6 ; kill "$(cat /tmp/sshkeygen2.pid)" 2>/dev/null )
echo "--- log ---"; cat /tmp/sshkeygen-run2.log
```

Expected: no crash/stack trace in the first seconds. Report log contents. Do not generate real keys here.

- [ ] **Step 4: Commit**

```bash
git add Sources/sshkey-gen/KeygenForm.swift
git commit -m "feat: form UI for keys panel, public-key display, existence warning"
```

---

## Task 6: Final verification

- [ ] **Step 1: Full build + test**

Run: `swift build && swift test`
Expected: build succeeds; all tests pass (34 expected).

- [ ] **Step 2: Release build**

Run: `swift build -c release`
Expected: succeeds.

- [ ] **Step 3: Update README features list**

In `README.md`, under `## Features`, add these bullets:

```markdown
- Shows the public key in the window after generation (toggleable; the private
  key is never displayed).
- Warns when a key with the chosen name already exists in the target directory.
- Collapsible "Saved keys" panel listing each generated key's name, comment, and
  the last 4 characters of its fingerprint.
```

- [ ] **Step 4: Commit**

```bash
git add README.md
git commit -m "docs: document keys panel, public-key display, existence check"
```
