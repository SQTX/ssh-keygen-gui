# Keys List + Public-Key Display + Existence Check — Design

Date: 2026-05-29
Builds on: the existing sshkey-gen app (GUI ssh-keygen + encrypted registry).

## Goals

Three additions to the existing app, keeping it simple, fast, secure, no networking, system frameworks only:

- **A. Saved-keys panel** — a collapsible side panel listing generated keys with name, comment, and the last 4 characters of each key's fingerprint.
- **B. Show-public-key toggle** — after a successful generation, optionally display the public key contents in the window. The private key is never displayed.
- **C. Existence check** — proactively warn in the UI when a key with the chosen name already exists in the target directory, before the user clicks Generate.

## Security constraints (unchanged)

- No networking.
- Apple system frameworks only (CryptoKit, Security), system `ssh-keygen`.
- The private key is never rendered on screen. Only the public key (not secret) may be shown.

## Architecture

### Core (library, testable)

1. **`Fingerprinter`** — wraps `ssh-keygen -l -f <pub>`.
   - `func fingerprint(ofPublicKeyAt path: String) -> String?` returns the full
     `SHA256:...` field, or `nil` if the file is missing / command fails.
   - `KeygenRunner` is refactored to call `Fingerprinter` instead of its own
     private fingerprint parsing (DRY). Behaviour unchanged.

2. **`KeygenResult` gains `publicKey: String`** — after generating, `KeygenRunner`
   reads the contents of the `.pub` file and includes them in the result. Empty
   string if the file cannot be read (non-fatal).

3. **`KeyListEntry`** — `{ name: String, comment: String, fingerprintSuffix: String? }`.
   `fingerprintSuffix` is the last 4 characters of the full fingerprint, or `nil`
   when the `.pub` file is not found.

4. **`KeyListLoader`** — builds `[KeyListEntry]` for display.
   - Init takes: a `KeyRegistry`, an SSH directory `URL`, and an injectable
     `fingerprintProvider: (String) -> String?` (defaults to a real `Fingerprinter`;
     a stub is injected in tests).
   - `func load() throws -> [KeyListEntry]`: decrypts the registry via
     `KeyRegistry.load()`, and for each entry resolves the fingerprint from
     `<sshDir>/<name>.pub`, taking the last 4 chars as the suffix.

**Fingerprint-lookup limitation (accepted):** the registry stores only
`name: comment` (no path), matching the human-readable format requested earlier.
The list resolves fingerprints from `~/.ssh/<name>.pub`. A key generated into a
nested subdirectory shows suffix `—` (nil). Changing this would require changing
the registry format; out of scope.

### UI (executable target)

`KeygenViewModel` (`@MainActor`) gains:
- `showPublicKey: Bool = true` — toggle state.
- `publicKeyText: String = ""` — set from `KeygenResult.publicKey` after a
  successful generation when `showPublicKey` is on; cleared otherwise.
- `keys: [KeyListEntry] = []`, `keysExpanded: Bool = false`,
  `keysError: String = ""` — saved-keys panel state.
- `keyExistsWarning: String = ""` — existence-check message.
- `func loadKeys()` — runs `KeyListLoader.load()` off the main actor, publishes
  results (or `keysError`) on main. Called when the panel expands and after each
  successful generation.
- `func refreshExistenceCheck()` — validates the current inputs via
  `KeygenValidator.make`; on success, sets `keyExistsWarning` if
  `FileManager` finds the private key path; clears it otherwise. Invalid inputs
  clear the warning (the form's own validation handles those at Generate time).

`KeygenForm` gains:
- A `Toggle("Show public key after generation", isOn: $vm.showPublicKey)` in the form.
- A public-key display area (selectable, monospaced) shown when `publicKeyText`
  is non-empty.
- An inline warning row when `keyExistsWarning` is non-empty (e.g. orange text
  "A key named <name> already exists in this directory").
- A right-side collapsible `DisclosureGroup("Saved keys", isExpanded: $vm.keysExpanded)`
  panel: a refresh button and a list of `KeyListEntry` rows showing
  `name`, `comment`, and `…<suffix>` (or `…—` when nil). Placed beside the form
  in an `HStack` so it reads as a side panel; collapsed by default.

## Data flow

```
Generate (existing) → KeygenRunner.run → KeygenResult{paths, fingerprint, publicKey}
  → if showPublicKey: publicKeyText = result.publicKey
  → loadKeys() refreshes the panel

Directory/Filename/Algorithm changed → refreshExistenceCheck()
  → KeygenValidator.make → FileManager.fileExists(privateKeyURL) → keyExistsWarning

Panel expanded / refresh tapped → loadKeys()
  → KeyListLoader.load() → [KeyListEntry] → keys
```

## Error handling

- Registry decrypt / Keychain failure during `loadKeys()` → `keysError`
  "Could not load keys" shown in the panel; generation unaffected.
- Missing `.pub` for an entry → suffix `nil`, rendered as `—`.
- Public-key file unreadable → `publicKey` empty, display skipped (non-fatal).
- Existence check on invalid inputs → warning cleared (no false alarms).
- Overwrite protection at generation time is unchanged (`KeygenRunner` still
  throws `.fileExists`); the existence check is an additional early warning, not
  a replacement.

## Testing

- **`Fingerprinter`**: integration test generates a real key in a temp dir and
  asserts the returned fingerprint starts with `SHA256:`; missing file → `nil`.
- **`KeygenRunner`**: existing tests stay green; add an assertion that
  `result.publicKey` begins with the algorithm prefix (e.g. `ssh-ed25519`).
- **`KeyListLoader`**: with an injected fingerprint stub and a temp registry —
  entries map to name/comment; suffix is the last 4 chars when the provider
  returns a fingerprint and `nil` when it returns `nil`; order preserved.
- UI (`KeygenViewModel`/`KeygenForm`) is not unit-tested; verified by manual
  smoke test.

## Out of scope (YAGNI)

- Deleting/renaming keys from the panel.
- Storing key paths in the registry / multi-directory fingerprint resolution.
- Copy-to-clipboard buttons (can be added later; selection is enough).
- Any private-key display.
