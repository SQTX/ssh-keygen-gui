import XCTest
import CryptoKit
@testable import SSHKeyGenCore

final class KeyRegistryTests: XCTestCase {
    var tmp: URL!
    var fileURL: URL!
    var crypto: RegistryCrypto!

    override func setUpWithError() throws {
        tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("registry-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        fileURL = tmp.appendingPathComponent(".keyregistry.enc")
        crypto = RegistryCrypto(key: SymmetricKey(size: .bits256))
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tmp)
    }

    func makeRegistry() -> KeyRegistry {
        KeyRegistry(fileURL: fileURL, crypto: crypto)
    }

    func testLoadMissingFileReturnsEmpty() throws {
        XCTAssertEqual(try makeRegistry().load(), [])
    }

    func testEnsureExistsCreatesEncryptedFile() throws {
        let reg = makeRegistry()
        try reg.ensureExists()
        XCTAssertTrue(FileManager.default.fileExists(atPath: fileURL.path))
        // File must not be plaintext.
        let raw = try Data(contentsOf: fileURL)
        XCTAssertFalse(String(data: raw, encoding: .utf8)?.contains(":") ?? false)
    }

    func testAppendAndReloadRoundTrip() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "work laptop")
        try reg.append(name: "id_rsa_backup", comment: "offsite backup")
        let entries = try reg.load()
        XCTAssertEqual(entries, [
            KeyEntry(name: "id_ed25519", comment: "work laptop"),
            KeyEntry(name: "id_rsa_backup", comment: "offsite backup"),
        ])
    }

    func testEmptyCommentRoundTrips() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "")
        XCTAssertEqual(try reg.load(), [KeyEntry(name: "id_ed25519", comment: "")])
    }

    func testFileHasMode600() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "x")
        let attrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.int16Value
        XCTAssertEqual(perms, 0o600)
    }

    func testCommentWithColonRoundTrips() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "host: prod-01")
        XCTAssertEqual(try reg.load(), [KeyEntry(name: "id_ed25519", comment: "host: prod-01")])
    }

    func testAppendWithFingerprintRoundTrips() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "work", fingerprint: "SHA256:ABCDend9")
        XCTAssertEqual(try reg.load(),
            [KeyEntry(name: "id_ed25519", comment: "work", fingerprint: "SHA256:ABCDend9")])
    }

    func testEmptyCommentWithFingerprintRoundTrips() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_ed25519", comment: "", fingerprint: "SHA256:XYZ")
        XCTAssertEqual(try reg.load(),
            [KeyEntry(name: "id_ed25519", comment: "", fingerprint: "SHA256:XYZ")])
    }

    func testCommentWithSpacesAndFingerprintRoundTrips() throws {
        let reg = makeRegistry()
        try reg.append(name: "id_rsa", comment: "two words", fingerprint: "SHA256:tok")
        XCTAssertEqual(try reg.load(),
            [KeyEntry(name: "id_rsa", comment: "two words", fingerprint: "SHA256:tok")])
    }

    func testLegacyLineWithoutFingerprintParsesNil() {
        let entries = KeyRegistry.parse("legacy: old comment")
        XCTAssertEqual(entries, [KeyEntry(name: "legacy", comment: "old comment", fingerprint: nil)])
    }
}
