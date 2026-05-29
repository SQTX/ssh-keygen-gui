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
