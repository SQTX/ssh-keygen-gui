# Stored Hash + Private-Key Display + Copy + Hide-Missing — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Store each key's fingerprint in the registry at generation time; hide deleted keys from the list; optionally display the private key behind a confirmation alert; add copy-to-clipboard buttons.

**Architecture:** Extend `KeyEntry`/`KeyRegistry` with a stored fingerprint (readable `name: comment SHA256:...` format, backward-compatible). `KeygenResult` gains `privateKey`. `KeyListLoader` uses the stored fingerprint and filters out keys whose `.pub` is gone. Wire new state + alert + clipboard into the view-model and form.

**Tech Stack:** Swift 5.9, SwiftUI, Foundation, CryptoKit, Security, AppKit (`NSPasteboard`). No new dependencies. No networking.

**Baseline:** 34 tests passing on branch `feat/keys-list-pubkey-display`.

---

## Task 1: Registry stores fingerprint

**Files:**
- Modify: `Sources/SSHKeyGenCore/KeyRegistry.swift`
- Test: `Tests/SSHKeyGenCoreTests/KeyRegistryTests.swift`

- [ ] **Step 1: Add failing tests**

Append these methods inside the existing `final class KeyRegistryTests` in `Tests/SSHKeyGenCoreTests/KeyRegistryTests.swift`:

```swift
    func testAppendWithFingerprintRoundTrips() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "work", fingerprint: "SHA256:ABCDend9")
        XCTAssertEqual(try reg.load(),
            [KeyEntry(name: "id_ed25519", comment: "work", fingerprint: "SHA256:ABCDend9")])
    }

    func testEmptyCommentWithFingerprintRoundTrips() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "", fingerprint: "SHA256:XYZ")
        XCTAssertEqual(try reg.load(),
            [KeyEntry(name: "id_ed25519", comment: "", fingerprint: "SHA256:XYZ")])
    }

    func testCommentWithSpacesAndFingerprintRoundTrips() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_rsa", comment: "two words", fingerprint: "SHA256:tok")
        XCTAssertEqual(try reg.load(),
            [KeyEntry(name: "id_rsa", comment: "two words", fingerprint: "SHA256:tok")])
    }

    func testLegacyLineWithoutFingerprintParsesNil() {
        let entries = KeyRegistry.parse("legacy: old comment")
        XCTAssertEqual(entries, [KeyEntry(name: "legacy", comment: "old comment", fingerprint: nil)])
    }
```

> Note: existing tests call `append(name:comment:)` and `KeyEntry(name:comment:)`
> — these keep working because the new parameters have defaults. `KeyEntry`
> equality now includes `fingerprint`, but those entries are stored with no
> fingerprint and parse back as `nil`, so they stay equal.

- [ ] **Step 2: Run tests, verify they fail**

Run: `swift test --filter KeyRegistryTests`
Expected: FAIL — `KeyEntry` has no `fingerprint`, `append` has no `fingerprint:` param.

- [ ] **Step 3: Implement**

In `Sources/SSHKeyGenCore/KeyRegistry.swift`, replace `KeyEntry`:

```swift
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
```

Replace `append`:

```swift
    public func append(name: String, comment: String, fingerprint: String? = nil) throws {
        var entries = try load()
        entries.append(KeyEntry(name: name, comment: comment, fingerprint: fingerprint))
        try save(entries)
    }
```

Replace `save`:

```swift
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
```

Replace `parse`:

```swift
    /// Parses `name: comment SHA256:...` lines. Splits on the FIRST colon for the
    /// name. If the last whitespace token of the remainder starts with `SHA256:`
    /// it is taken as the fingerprint; otherwise the fingerprint is nil (this is
    /// how legacy `name: comment` lines parse).
    static func parse(_ text: String) -> [KeyEntry] {
        text.split(separator: "\n", omittingEmptySubsequences: true).compactMap { line in
            guard let idx = line.firstIndex(of: ":") else { return nil }
            let name = line[..<idx].trimmingCharacters(in: .whitespaces)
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
```

- [ ] **Step 4: Run tests**

Run: `swift test`
Expected: PASS — all green (38 tests).

- [ ] **Step 5: Commit**

```bash
git add Sources/SSHKeyGenCore/KeyRegistry.swift Tests/SSHKeyGenCoreTests/KeyRegistryTests.swift
git commit -m "feat: store key fingerprint in registry (backward-compatible)"
```

---

## Task 2: KeygenResult gains privateKey

**Files:**
- Modify: `Sources/SSHKeyGenCore/KeygenRunner.swift`
- Test: `Tests/SSHKeyGenCoreTests/KeygenRunnerTests.swift`

- [ ] **Step 1: Add failing test**

Append inside `final class KeygenRunnerTests`:

```swift
    func testResultIncludesPrivateKeyContents() throws {
        let result = try KeygenRunner().run(request())
        XCTAssertTrue(result.privateKey.contains("PRIVATE KEY"))
    }
```

- [ ] **Step 2: Run, verify fail**

Run: `swift test --filter KeygenRunnerTests`
Expected: FAIL — `KeygenResult` has no member `privateKey`.

- [ ] **Step 3: Implement**

In `Sources/SSHKeyGenCore/KeygenRunner.swift`, update `KeygenResult`:

```swift
public struct KeygenResult: Equatable, Sendable {
    public let privateKeyPath: String
    public let publicKeyPath: String
    public let fingerprint: String
    public let publicKey: String
    public let privateKey: String
}
```

In `run(_:)`, after the `publicKey` line, add a `privateKey` read and pass it to the result:

```swift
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
```

- [ ] **Step 4: Run tests**

Run: `swift test`
Expected: PASS (39 tests).

- [ ] **Step 5: Commit**

```bash
git add Sources/SSHKeyGenCore/KeygenRunner.swift Tests/SSHKeyGenCoreTests/KeygenRunnerTests.swift
git commit -m "feat: include private key contents in KeygenResult"
```

---

## Task 3: KeyListLoader uses stored fingerprint + hides missing keys

**Files:**
- Modify: `Sources/SSHKeyGenCore/KeyListLoader.swift`
- Test: `Tests/SSHKeyGenCoreTests/KeyListLoaderTests.swift` (full rewrite — the init signature changes)

- [ ] **Step 1: Rewrite the tests**

Replace the ENTIRE contents of `Tests/SSHKeyGenCoreTests/KeyListLoaderTests.swift` with:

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

    func makeRegistry() -> KeyRegistry { KeyRegistry(fileURL: registryURL, crypto: crypto) }

    func touchPub(_ name: String) throws {
        try Data("pub".utf8).write(to: tmp.appendingPathComponent(name + ".pub"))
    }

    func testShowsEntryWithExistingPubAndStoredSuffix() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "work", fingerprint: "SHA256:longEND9")
        try touchPub("id_ed25519")

        let entries = try KeyListLoader(registry: reg, sshDirectory: tmp).load()
        XCTAssertEqual(entries,
            [KeyListEntry(name: "id_ed25519", comment: "work", fingerprintSuffix: "END9")])
    }

    func testHidesEntryWhenPubMissing() throws {
        let reg = makeRegistry()
        try reg.append(name: "deleted", comment: "gone", fingerprint: "SHA256:zzzz")
        // No .pub file created → must be hidden.
        let entries = try KeyListLoader(registry: reg, sshDirectory: tmp).load()
        XCTAssertEqual(entries, [])
    }

    func testNilFingerprintGivesNilSuffix() throws {
        let reg = makeRegistry()
        try reg.append(name: "legacy", comment: "x", fingerprint: nil)
        try touchPub("legacy")
        let entries = try KeyListLoader(registry: reg, sshDirectory: tmp).load()
        XCTAssertEqual(entries.count, 1)
        XCTAssertNil(entries[0].fingerprintSuffix)
    }

    func testEmptyRegistryReturnsEmpty() throws {
        XCTAssertEqual(try KeyListLoader(registry: makeRegistry(), sshDirectory: tmp).load(), [])
    }
}
```

- [ ] **Step 2: Run, verify fail**

Run: `swift test --filter KeyListLoaderTests`
Expected: FAIL — old init had `fingerprintProvider`; tests use new init / behaviour.

- [ ] **Step 3: Implement**

Replace the ENTIRE contents of `Sources/SSHKeyGenCore/KeyListLoader.swift` with:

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
```

- [ ] **Step 4: Run tests**

Run: `swift test`
Expected: PASS (39 tests). The view-model already calls
`KeyListLoader(registry:sshDirectory:)`, which still compiles.

- [ ] **Step 5: Commit**

```bash
git add Sources/SSHKeyGenCore/KeyListLoader.swift Tests/SSHKeyGenCoreTests/KeyListLoaderTests.swift
git commit -m "feat: KeyListLoader uses stored fingerprint and hides deleted keys"
```

---

## Task 4: ViewModel — fingerprint passthrough, private key, clipboard

**Files:**
- Modify: `Sources/sshkey-gen/KeygenViewModel.swift`

> UI logic; verified by build (and manual smoke test in Task 6).

- [ ] **Step 1: Import AppKit**

At the top of `Sources/sshkey-gen/KeygenViewModel.swift`, add `import AppKit` (after `import SwiftUI`).

- [ ] **Step 2: Add published state**

After the existing `@Published var publicKeyText: String = ""`, add:

```swift
    @Published var showPrivateKey: Bool = false
    @Published var privateKeyWarningPresented: Bool = false
    @Published var privateKeyText: String = ""
```

- [ ] **Step 3: Pass the fingerprint to the registry**

Replace `recordInRegistry` with:

```swift
    /// Registry is secondary: a failure here must not hide a successful keygen.
    private func recordInRegistry(name: String, comment: String, fingerprint: String) {
        do {
            try makeRegistry().append(name: name, comment: comment, fingerprint: fingerprint)
        } catch {
            statusMessage += "\n(Warning: could not update key registry: \(error))"
        }
    }
```

- [ ] **Step 4: Update generate()**

In `generate()`:
- After the existing `publicKeyText = ""` near the top, add: `privateKeyText = ""`
- In the `Task` success branch, replace the `recordInRegistry(...)` call with:

```swift
                recordInRegistry(name: request.filename, comment: request.comment,
                                 fingerprint: keyResult.fingerprint)
```

- After the existing `publicKeyText = showPublicKey ? keyResult.publicKey : ""` line, add:

```swift
                privateKeyText = showPrivateKey ? keyResult.privateKey : ""
```

- [ ] **Step 5: Add cancelPrivateKey() and copyToClipboard()**

Add these methods to the class (e.g. after `refreshExistenceCheck()`):

```swift
    func cancelPrivateKey() {
        showPrivateKey = false
    }

    func copyToClipboard(_ text: String) {
        guard !text.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
```

- [ ] **Step 6: Build**

Run: `swift build`
Expected: builds with no errors.

- [ ] **Step 7: Commit**

```bash
git add Sources/sshkey-gen/KeygenViewModel.swift
git commit -m "feat: view-model fingerprint passthrough, private-key state, clipboard"
```

---

## Task 5: Form — private-key checkbox + alert, copy buttons, private-key area

**Files:**
- Modify: `Sources/sshkey-gen/KeygenForm.swift`

- [ ] **Step 1: Add the private-key toggle to the Form**

In `formColumn`'s `Form { ... }`, immediately AFTER the existing
`Toggle("Show public key after generation", isOn: $vm.showPublicKey)` line, add:

```swift
                Toggle("Show private key (dangerous)", isOn: $vm.showPrivateKey)
                    .onChange(of: vm.showPrivateKey) { newValue in
                        if newValue { vm.privateKeyWarningPresented = true }
                    }
```

- [ ] **Step 2: Attach the confirmation alert**

Add this `.alert` modifier to the `formColumn` VStack — place it right after the
existing `.frame(minWidth: 460)` modifier at the end of `formColumn`:

```swift
        .alert("Show private key?", isPresented: $vm.privateKeyWarningPresented) {
            Button("Cancel", role: .cancel) { vm.cancelPrivateKey() }
            Button("Show", role: .destructive) { }
        } message: {
            Text("The private key will be shown in plaintext on screen. Anyone who can see your screen — including screen sharing or screenshots — can copy it. Only enable this if you are alone and trust your surroundings.")
        }
```

> When the user unchecks the box, `cancelPrivateKey()` (from the Cancel button)
> sets `showPrivateKey = false`, which re-fires `onChange` with `false` and does
> not present the alert again — no loop.

- [ ] **Step 3: Add a Copy button to the public-key area**

Replace the existing public-key block:

```swift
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
```

with:

```swift
            if !vm.publicKeyText.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Public key").font(.headline)
                    HStack(alignment: .top, spacing: 8) {
                        ScrollView {
                            Text(vm.publicKeyText)
                                .font(.system(.callout, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(maxHeight: 80)
                        Button("Copy") { vm.copyToClipboard(vm.publicKeyText) }
                    }
                }
            }
```

- [ ] **Step 4: Add the private-key area**

Immediately AFTER the public-key block (and before the trailing `Spacer()` in
`formColumn`), add:

```swift
            if !vm.privateKeyText.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Private key").font(.headline).foregroundColor(.red)
                    HStack(alignment: .top, spacing: 8) {
                        ScrollView {
                            Text(vm.privateKeyText)
                                .font(.system(.callout, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(maxHeight: 120)
                        Button("Copy") { vm.copyToClipboard(vm.privateKeyText) }
                    }
                }
            }
```

- [ ] **Step 5: Build**

Run: `swift build`
Expected: builds. If single-parameter `.onChange(of:) { newValue in }` is
rejected by the toolchain, use the form that compiles (the existing `.onChange`
calls in this file already use the single-parameter form, so it should be fine);
adapt minimally if needed and report.

- [ ] **Step 6: Non-interactive launch smoke test**

```bash
( swift run sshkey-gen >/tmp/sshkeygen-run3.log 2>&1 & echo $! >/tmp/sshkeygen3.pid ; sleep 6 ; kill "$(cat /tmp/sshkeygen3.pid)" 2>/dev/null )
echo "--- log ---"; cat /tmp/sshkeygen-run3.log
```

Expected: no crash/stack trace in the first seconds. Report the log. Do NOT
generate real keys here.

- [ ] **Step 7: Commit**

```bash
git add Sources/sshkey-gen/KeygenForm.swift
git commit -m "feat: private-key checkbox+alert, copy buttons, private-key area"
```

---

## Task 6: Final verification + README

- [ ] **Step 1: Full build + test**

Run: `swift build && swift test`
Expected: build succeeds; all tests pass (39 expected).

- [ ] **Step 2: Release build**

Run: `swift build -c release`
Expected: succeeds.

- [ ] **Step 3: Update README features**

In `README.md`, under `## Features`, add:

```markdown
- Optionally displays the private key after generation, behind an explicit
  checkbox and a confirmation dialog (off by default).
- Copy buttons place the public or private key on the clipboard.
- The saved-keys list hides keys whose `.pub` file no longer exists and shows the
  fingerprint stored at generation time (not recomputed live).
```

- [ ] **Step 4: Commit**

```bash
git add README.md
git commit -m "docs: document stored hash, private-key display, copy, hide-missing"
```
