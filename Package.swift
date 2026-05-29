// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "sshkey-gen",
    platforms: [.macOS(.v13)],
    targets: [
        .target(name: "SSHKeyGenCore"),
        .executableTarget(
            name: "sshkey-gen",
            dependencies: ["SSHKeyGenCore"]
        ),
        .testTarget(
            name: "SSHKeyGenCoreTests",
            dependencies: ["SSHKeyGenCore"]
        ),
    ]
)
