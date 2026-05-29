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

    func makeRegistry() -> KeyRegistry { KeyRegistry(fileURL: registryURL, crypto: crypto) }

    func touchPub(_ name: String) throws {
        try Data("pub".utf8).write(to: tmp.appendingPathComponent(name + ".pub"))
    }

    func testShowsEntryWithExistingPubAndStoredSuffix() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "work", fingerprint: "SHA256:longEND9")
        try touchPub("id_ed25519")

        let entries = try KeyListLoader(registry: reg, sshDirectory: tmp).load()
        XCTAssertEqual(entries,
            [KeyListEntry(name: "id_ed25519", comment: "work", fingerprintSuffix: "END9")])
    }

    func testHidesEntryWhenPubMissing() throws {
        let reg = makeRegistry()
        try reg.append(name: "deleted", comment: "gone", fingerprint: "SHA256:zzzz")
        // No .pub file created → must be hidden.
        let entries = try KeyListLoader(registry: reg, sshDirectory: tmp).load()
        XCTAssertEqual(entries, [])
    }

    func testNilFingerprintGivesNilSuffix() throws {
        let reg = makeRegistry()
        try reg.append(name: "legacy", comment: "x", fingerprint: nil)
        try touchPub("legacy")
        let entries = try KeyListLoader(registry: reg, sshDirectory: tmp).load()
        XCTAssertEqual(entries.count, 1)
        XCTAssertNil(entries[0].fingerprintSuffix)
    }

    func testEmptyRegistryReturnsEmpty() throws {
        XCTAssertEqual(try KeyListLoader(registry: makeRegistry(), sshDirectory: tmp).load(), [])
    }
}
