// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "ssh-keygen-gui",
    platforms: [.macOS(.v13)],
    targets: [
        .target(name: "SSHKeyGenCore"),
        .executableTarget(
            name: "ssh-keygen-gui",
            dependencies: ["SSHKeyGenCore"]
        ),
        .testTarget(
            name: "SSHKeyGenCoreTests",
            dependencies: ["SSHKeyGenCore"]
        ),
    ]
)
