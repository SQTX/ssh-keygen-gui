# Installing ssh-keygen-gui

There is no ready-made package: you build the program on your own Mac. You need
macOS 13 or later and the Xcode command-line tools (`swift`).

To only try it, run `swift run -c release ssh-keygen-gui` in the repository.
The steps below give you a signed program that you can start from any directory.

## Why sign it

The program keeps the key to its list of saved keys in the macOS Keychain.
Code-signing with a stable self-signed certificate lets the Keychain "Always
Allow" stick across rebuilds, so that key is read without a password prompt at
every launch.

## Steps

1. Once: create a self-signed **Code Signing** certificate named
   `sshkey-gen-signing` in Keychain Access → Certificate Assistant → Create a
   Certificate (Identity Type: Self-Signed Root, Certificate Type: Code Signing).
2. In the root of the repository, build, sign and link the program:

   ```bash
   swift build -c release
   codesign --force --sign "sshkey-gen-signing" .build/release/ssh-keygen-gui
   mkdir -p ~/bin
   ln -sf "$PWD/.build/release/ssh-keygen-gui" ~/bin/ssh-keygen-gui
   ```

   Make sure `~/bin` is on your `PATH`; if it is not, add
   `export PATH="$HOME/bin:$PATH"` to `~/.zshrc`.
3. Start `ssh-keygen-gui`, generate a key, then click **Always Allow** on the
   Keychain prompt.

The link points into the repository, so keep the folder where it is.

## After an update

Run `swift build -c release` and the `codesign` command again. The same
certificate keeps the Keychain authorization.
