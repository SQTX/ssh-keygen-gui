# ssh-keygen-gui

A small, secure macOS GUI front-end for `ssh-keygen`, written in Swift/SwiftUI.
No networking. No third-party dependencies.

## Requirements

- macOS 13+
- Xcode command-line tools (`swift`)

## Build & run

```bash
swift build -c release
swift run ssh-keygen-gui
```

## Install (code-sign + add to PATH)

Code-signing with a stable self-signed certificate lets the Keychain "Always
Allow" stick across rebuilds, so the registry key is read without a password
prompt every launch.

1. One-time: create a self-signed **Code Signing** certificate named
   `sshkey-gen-signing` via Keychain Access → Certificate Assistant → Create a
   Certificate (Identity Type: Self-Signed Root, Certificate Type: Code Signing).
2. Build, sign, and symlink:

   ```bash
   swift build -c release
   codesign --force --sign "sshkey-gen-signing" .build/release/ssh-keygen-gui
   mkdir -p ~/bin
   ln -sf "$PWD/.build/release/ssh-keygen-gui" ~/bin/ssh-keygen-gui
   ```

   Ensure `~/bin` is on your `PATH` (add `export PATH="$HOME/bin:$PATH"` to
   `~/.zshrc` if needed).
3. First run: generate a key, then click **Always Allow** on the Keychain prompt.

Re-run the `codesign` step after every `swift build` (the same certificate keeps
the Keychain authorization).

## Features

- Generates ed25519 or RSA (2048/3072/4096) keys via the system `ssh-keygen`.
- Choose target directory (default `~/.ssh`, nested dirs created with mode 700),
  filename, passphrase, and comment.
- Refuses to overwrite an existing key.
- Maintains an encrypted registry of generated keys and their comments at
  `~/.ssh/.keyregistry.enc` (AES-256-GCM; key stored in the macOS Keychain).
- Shows the public key in the window after generation (toggleable).
- Warns when a key with the chosen name already exists in the target directory.
- Collapsible "Saved keys" panel listing each generated key's name, comment, and
  the last 4 characters of its fingerprint.
- Optionally displays the private key after generation, behind an explicit
  checkbox and a confirmation dialog (off by default).
- Copy buttons place the public or private key on the clipboard.
- The saved-keys list hides keys whose `.pub` file no longer exists and shows the
  fingerprint stored at generation time (not recomputed live).

## Security notes

- The passphrase is passed to `ssh-keygen` via `-N`, briefly visible in the
  local process table. This is an accepted trade-off for a single-user machine.
- The registry is never written in plaintext; its encryption key lives only in
  the Keychain (accessible when unlocked).
