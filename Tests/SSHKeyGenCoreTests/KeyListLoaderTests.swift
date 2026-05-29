import XCTest
import CryptoKit
@testable import SSHKeyGenCore

final class KeyListLoaderTests: XCTestCase {
    var tmp: URL!
    var registryURL: URL!
    var crypto: RegistryCrypto!

    override func setUpWithError() throws {
        tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("kll-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        registryURL = tmp.appendingPathComponent(".keyregistry.enc")
        crypto = RegistryCrypto(key: SymmetricKey(size: .bits256))
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tmp)
    }

    func makeLoader(fingerprint: @escaping (String) -> String?) -> KeyListLoader {
        let registry = KeyRegistry(fileURL: registryURL, crypto: crypto)
        return KeyListLoader(registry: registry, sshDirectory: tmp, fingerprintProvider: fingerprint)
    }

    func testMapsNameCommentAndSuffix() throws {
        let registry = KeyRegistry(fileURL: registryURL, crypto: crypto)
        try registry.append(name: "id_ed25519", comment: "work")
        try registry.append(name: "id_rsa", comment: "backup")

        let loader = makeLoader { _ in "SHA256:longhashEND9" }
        let entries = try loader.load()

        XCTAssertEqual(entries.count, 2)
        XCTAssertEqual(entries[0], KeyListEntry(name: "id_ed25519", comment: "work", fingerprintSuffix: "END9"))
        XCTAssertEqual(entries[1], KeyListEntry(name: "id_rsa", comment: "backup", fingerprintSuffix: "END9"))
    }

    func testNilFingerprintGivesNilSuffix() throws {
        let registry = KeyRegistry(fileURL: registryURL, crypto: crypto)
        try registry.append(name: "id_ed25519", comment: "x")

        let loader = makeLoader { _ in nil }
        let entries = try loader.load()
        XCTAssertEqual(entries[0].fingerprintSuffix, nil)
    }

    func testEmptyRegistryReturnsEmpty() throws {
        let loader = makeLoader { _ in "SHA256:zzzz" }
        XCTAssertEqual(try loader.load(), [])
    }

    func testFingerprintProviderReceivesPubPath() throws {
        let registry = KeyRegistry(fileURL: registryURL, crypto: crypto)
        try registry.append(name: "id_ed25519", comment: "x")

        var seenPath = ""
        let loader = makeLoader { path in seenPath = path; return "SHA256:abcd" }
        _ = try loader.load()
        XCTAssertEqual(seenPath, tmp.appendingPathComponent("id_ed25519.pub").path)
    }
}
