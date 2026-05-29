import SwiftUI
import SSHKeyGenCore

struct KeygenForm: View {
    @StateObject private var vm = KeygenViewModel()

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
}
