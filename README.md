<p align="center">
  <img src="docs/img/logo.svg" width="128" alt="ssh-keygen-gui logo: a white key on a green square">
</p>

<h1 align="center">ssh-keygen-gui</h1>

<p align="center">
  Create SSH keys on a Mac by filling in a form, and keep an encrypted list of them.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-13%2B-black" alt="macOS 13 or later">
  <img src="https://img.shields.io/badge/Swift-5.9%2B-orange" alt="Swift 5.9 or later">
  <img src="https://img.shields.io/badge/dependencies-none-blue" alt="No third-party dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-green" alt="MIT licence"></a>
</p>

<p align="center">
  <img src="docs/img/screen-key.png" width="800" alt="The window after creating a key: the form, the new public key with a Copy button and the list of saved keys">
</p>

A small window over the `ssh-keygen` that comes with macOS, for people who do not want to
remember its options. The keys are ordinary OpenSSH files, made by the system tool itself.
The program does no networking and uses no third-party code.

## Build and run

There is no package to download yet. You need macOS 13 or later and the Xcode command-line
tools. In a copy of this repository:

```bash
swift run -c release ssh-keygen-gui
```

The first time you generate a key or open the list of saved keys, macOS may ask for access
to the Keychain. To start the program from any directory, and to keep that question from
coming back after every rebuild, follow [docs/INSTALL.md](docs/INSTALL.md).

## What it does

- **Generates keys**: ed25519, or RSA with 2048, 3072 or 4096 bits.
- **Lets you choose** the directory, file name, passphrase and comment. The default is
  `~/.ssh`; the directory must be inside your home folder and is created if it is missing.
- **Never overwrites a key**: it warns you while you type a name that is already taken, and
  refuses to generate.
- **Shows the public key** when it is ready, with a button that copies it.
- **Shows the private key only if you ask**: the option is off, and asks you to confirm.
- **Lists your saved keys** with their comment and the last four characters of the
  fingerprint. The list covers keys made with this program that are directly in `~/.ssh`.

## Security

- **The passphrase is briefly visible** in the process table of your Mac, because it is
  passed to `ssh-keygen` as an argument (`-N`). This is an accepted trade-off for a Mac with
  a single user; on a shared one, use `ssh-keygen` in the terminal.
- **The list of keys is encrypted** with AES-256-GCM in `~/.ssh/.keyregistry.enc`. It holds
  names, comments and fingerprints, never the keys themselves. Its encryption key is in the
  macOS Keychain.
- **A copied private key stays on the clipboard** until you copy something else.

## Contributing

Bug reports, ideas and pull requests are welcome. Run the tests before you send a change;
they use temporary directories and touch neither your `~/.ssh` nor your Keychain:

```bash
swift test
```

## Licence

[MIT](LICENSE)

<p align="center">
  <img src="docs/img/sqtx-logo.svg" width="90" alt="SQTX"><br>
  <sub>Made by Jakub SQTX Sitarczyk · Copyright © 2026 SQTX</sub>
</p>
