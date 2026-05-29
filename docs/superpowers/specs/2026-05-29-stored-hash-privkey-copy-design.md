# Stored Hash + Private-Key Display + Copy + Prune-Missing — Design

Date: 2026-05-29
Builds on: sshkey-gen with the saved-keys panel / public-key display / existence check.

## Goals (4 changes)

1. **Stored fingerprint** — the encrypted registry stores each key's fingerprint,
   computed once at generation, instead of recomputing it live when the list is
   shown (live recompute protects against nothing).
2. **Hide missing keys** — the saved-keys list shows only keys whose `.pub` file
   still exists; deleted keys disappear from the list on refresh. The registry
   record is not deleted (non-destructive).
3. **Private-key display (gated)** — a checkbox to also show the private key after
   generation, guarded by a confirmation alert. Off by default.
4. **Copy to clipboard** — a Copy button beside the public-key area and the
   private-key area.

## Security constraints (unchanged)

- No networking. Apple system frameworks only (CryptoKit, Security, AppKit
  pasteboard). System `ssh-keygen`.
- Private key shown ONLY behind an explicit checkbox + confirmation alert, and
  only for a key generated while the toggle is on. The private key is never
  written to the registry, logs, or any persisted file by this app.

## Registry format change

Current line: `name: comment`. New line appends the fingerprint:

```
id_ed25519: work laptop SHA256:AbCd...EnD9
id_rsa: backup SHA256:Zz...123
legacy_key: old comment with no hash
```

- Serialization: `"\(name): \(comment)"`, and if a fingerprint exists append
  `" \(fingerprint)"` (a single space then the full `SHA256:...`).
- Parsing: split on the FIRST `:` → `name` and `rest`. Trim `rest`. If the last
  whitespace-separated token of `rest` starts with `SHA256:`, that token is the
  fingerprint and the comment is `rest` minus that token (trimmed); otherwise the
  fingerprint is `nil` and the comment is all of `rest`.
- **Backward compatibility:** old `name: comment` lines (no trailing `SHA256:`
  token) parse with `fingerprint == nil`. Existing registry files keep working.
- **Accepted edge case:** a comment whose final token literally begins with
  `SHA256:` would be misparsed as a fingerprint. Rare; documented, not handled.

## Architecture / unit changes

### Core

- **`KeyEntry`** gains `fingerprint: String?`. `init(name:comment:fingerprint:)`.
- **`KeyRegistry`**
  - `append(name:comment:fingerprint:)` (fingerprint defaults to `nil` for
    callers that don't have one).
  - `save`/`parse` use the new line format above. `parse` is updated to extract
    the trailing `SHA256:` token.
- **`KeygenResult`** gains `privateKey: String` (contents of the private-key
  file, read after generation; empty string if unreadable). It already has
  `publicKey` and `fingerprint`.
- **`KeygenRunner.run`** additionally reads the private-key file into
  `KeygenResult.privateKey`.
- **`KeyListLoader`** is reworked:
  - Init: `KeyRegistry`, `sshDirectory: URL`, `fileManager: FileManager = .default`.
    (The injectable fingerprint provider is removed — fingerprints come from the
    registry now.)
  - `load()`: `registry.load()`, keep only entries whose
    `<sshDirectory>/<name>.pub` exists, map each to
    `KeyListEntry(name, comment, fingerprintSuffix: entry.fingerprint.map { last4 })`.
  - `KeyListEntry` is unchanged (`name, comment, fingerprintSuffix`).

### UI (`KeygenViewModel`, `@MainActor`)

New state:
- `showPrivateKey: Bool = false` — checkbox binding.
- `privateKeyWarningPresented: Bool = false` — drives the confirmation alert.
- `privateKeyText: String = ""` — shown only when populated.

Behaviour:
- When `showPrivateKey` transitions to `true` (user checked the box), the view
  presents the confirmation alert. On **Cancel**, `showPrivateKey` is set back to
  `false`. On **Confirm**, it stays `true`. (The view owns the alert; the
  view-model exposes the flag and a `cancelPrivateKey()` helper.)
- `generate()`: sets `privateKeyText = (showPrivateKey ? keyResult.privateKey : "")`
  on success; resets it to `""` at the start of each run.
- `recordInRegistry(name:comment:fingerprint:)` now passes
  `keyResult.fingerprint` through to `KeyRegistry.append`.
- `copyToClipboard(_ text:)` — clears and writes the string to
  `NSPasteboard.general`.

### UI (`KeygenForm`)

- Add `Toggle("Show private key (dangerous)", isOn: $vm.showPrivateKey)` to the
  form, and an `.alert` bound to `vm.privateKeyWarningPresented` with the warning
  text and Cancel/Show buttons.
- Public-key area becomes an `HStack`: the existing scroll/text on the left, a
  `Button("Copy") { vm.copyToClipboard(vm.publicKeyText) }` on the right.
- Private-key area (shown when `privateKeyText` non-empty): a red "Private key"
  header, the monospaced selectable contents, and a `Copy` button on the right.
- Saved-keys panel and existence warning are unchanged in layout.

## Data flow

```
generate() → KeygenRunner.run → KeygenResult{paths, fingerprint, publicKey, privateKey}
  → recordInRegistry(name, comment, fingerprint)   // stored once
  → publicKeyText = showPublicKey ? result.publicKey : ""
  → privateKeyText = showPrivateKey ? result.privateKey : ""
  → loadKeys()

loadKeys() → KeyListLoader.load()
  → registry.load() → filter(.pub exists) → map(stored fingerprint → last4)
```

## Error handling

- Registry decrypt/Keychain failure on load → `keysError` (unchanged).
- Private-key file unreadable → `privateKey == ""`, display skipped.
- Missing `.pub` → entry hidden from the list (this is the deletion behaviour).
- Clipboard copy of empty string → no-op.

## Testing

- **`KeyRegistry`**: append with a fingerprint round-trips (name, comment,
  fingerprint); append without a fingerprint → `nil`; parsing a legacy
  `name: comment` line → `nil`; empty comment + fingerprint round-trips.
- **`KeyListLoader`**: entry with an existing `.pub` and a stored fingerprint →
  correct last-4 suffix; entry whose `.pub` is absent → excluded from the result;
  entry present but fingerprint `nil` → suffix `nil`.
- **`KeygenRunner`**: `result.privateKey` contains a private-key marker
  (e.g. `PRIVATE KEY`).
- UI (`KeygenViewModel`/`KeygenForm`) not unit-tested; manual smoke test:
  checkbox raises alert, Cancel reverts, Confirm shows private key after
  generation, Copy buttons populate the clipboard, deleting a key file then
  Refresh removes it from the list.

## Out of scope (YAGNI)

- Pruning registry entries for deleted files (kept on purpose).
- Verifying a key file against its stored fingerprint (the stored hash enables
  this later, but it is not built now).
- Per-row copy/delete in the saved-keys panel.
