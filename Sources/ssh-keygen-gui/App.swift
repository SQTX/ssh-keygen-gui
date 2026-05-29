import SwiftUI
import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Bare SPM executables launch as accessory apps; promote to a normal
        // foreground GUI app so the window appears and gains focus.
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }
}

@main
struct SSHKeyGenApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate

    var body: some Scene {
        WindowGroup("SSH Key Generator") {
            KeygenForm()
                .frame(minWidth: 480, minHeight: 540)
        }
        .windowResizability(.contentSize)
    }
}
