# sshkey-gen — Design

Date: 2026-05-29

## Goal

Simple, fast, secure macOS GUI front-end for `ssh-keygen`. Launched from the
terminal as a SwiftUI executable. No network features. Only essential libraries.

## Constraints

- Language: Swift, SwiftUI.
- Packaging: Swift Package Manager executable (`swift build` → `./sshkey-gen`).
- No external dependencies. No crypto libraries — delegate generation to the
  system `ssh-keygen`.
- No network APIs of any kind.
- Security first: minimal surface area, no silent overwrites, validated paths.

## Architecture

Three focused units, plus the app entry point.

1. **`KeygenForm` (SwiftUI View)** — the single-window form. Owns UI state,
   performs live validation, renders the result/error area. Knows nothing about
   `Process`.
2. **`KeygenRequest` (struct/model)** — validated, immutable parameters. Builds
   the `ssh-keygen` argument list. Pure, fully unit-testable. No I/O.
3. **`KeygenRunner`** — executes `/usr/bin/ssh-keygen` via `Foundation.Process`,
   captures stdout/stderr/exit code, returns a typed result. The only unit that
   touches the filesystem/process.

`App` entry (`@main`) wires a single `WindowGroup` containing `KeygenForm`.

## UI fields

| Field        | Default        | Notes |
|--------------|----------------|-------|
| Directory    | `~/.ssh/`      | Optional nested subdir; created with mode `700` if missing. |
| Filename     | `id_ed25519`   | Base name; public key is `<name>.pub`. |
| Algorithm    | `ed25519`      | Choice: `ed25519` \| `rsa`. |
| Bits         | `3072` (RSA)   | Shown only for RSA: `2048` / `3072` / `4096`. Ignored for ed25519. |
| Passphrase   | (empty)        | SecureField. |
| Confirm      | (empty)        | SecureField; must equal passphrase. |
| Comment      | `user@host`    | Optional; maps to `-C`. |

A **Generate** button runs the request. A result area shows the fingerprint and
both file paths on success, or stderr on failure.

## Data flow

```
KeygenForm (input)
   → validate
   → KeygenRequest (immutable, validated)
   → KeygenRunner.run(request)
      → Process(/usr/bin/ssh-keygen, args)
   → KeygenResult { paths, fingerprint } | KeygenError
   → KeygenForm (render)
```

## ssh-keygen invocation

Absolute binary path `/usr/bin/ssh-keygen` (no `PATH` lookup → no PATH hijack).

Argument list built by `KeygenRequest`:

```
-t <algorithm>
[-b <bits>]            # RSA only
-f <resolved/path>
-C <comment>           # only if non-empty
-N <passphrase>        # may be empty string for no passphrase
-q                     # quiet
```

### Passphrase handling — accepted risk

The passphrase is passed via the `-N` argument. This is briefly visible in the
local process table (`ps`) while `ssh-keygen` runs. **This is the one accepted
risk**, deliberately chosen for simplicity on a single-user macOS machine. A PTY
approach (passphrase never in argv) was considered and rejected as unnecessary
complexity for this threat model. Documented here so it is a conscious decision,
not an oversight.

## Security

- **No network**: no URLSession/Network imports; nothing requires network
  entitlement.
- **Permissions**: created directories are `chmod 700`. `ssh-keygen` itself sets
  `600` on the private key and `644` on the public key.
- **Overwrite protection**: refuse to run if the target private key file already
  exists. No silent clobber; user must pick a new name or remove the old file.
- **Path validation**: expand `~`, reject any path containing `..` (traversal),
  require the resolved directory to be inside the user's home directory.
- **Binary**: absolute path, no shell — `Process` invoked with explicit
  `executableURL` and `arguments`, never via `/bin/sh -c`.
- **Input validation**: filename restricted to a safe charset
  (`[A-Za-z0-9._-]`), non-empty; passphrase confirm must match before run.

## Error handling

- Missing `/usr/bin/ssh-keygen` → clear message, no crash.
- Non-zero exit → display captured stderr verbatim.
- Existing target file → blocked before the process is spawned.
- Invalid path / filename / mismatched passphrase → inline validation, Generate
  disabled until resolved.

## Testing

- **`KeygenRequest`** (pure): argument-list construction per algorithm, RSA bits
  inclusion/omission, comment omission when empty, filename/path validation
  (good and traversal cases), passphrase-confirm logic.
- **`KeygenRunner`** (integration): run against a temp directory, assert files
  created with correct modes and that a fingerprint is parsed; overwrite
  protection blocks a second run.

## Out of scope (YAGNI)

- ECDSA, FIDO/`-sk` keys, DSA.
- Editing/rotating existing keys, ssh-agent integration, `authorized_keys`
  management.
- Any network upload (e.g. copying key to a remote host).
- `.app` bundle / Dock icon (executable only).
