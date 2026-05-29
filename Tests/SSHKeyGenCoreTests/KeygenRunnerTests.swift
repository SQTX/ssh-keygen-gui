import XCTest
@testable import SSHKeyGenCore

final class KeygenRunnerTests: XCTestCase {
    var tmp: URL!

    override func setUpWithError() throws {
        tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("sshkeygen-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tmp)
    }

    func request(filename: String = "id_ed25519") -> KeygenRequest {
        KeygenRequest(
            directory: tmp, filename: filename, algorithm: .ed25519,
            bits: .b3072, passphrase: "", comment: "test@unit"
        )
    }

    func testGeneratesKeyPairAndFingerprint() throws {
        let runner = KeygenRunner()
        let result = try runner.run(request())

        XCTAssertTrue(FileManager.default.fileExists(atPath: result.privateKeyPath))
        XCTAssertTrue(FileManager.default.fileExists(atPath: result.publicKeyPath))
        XCTAssertTrue(result.fingerprint.hasPrefix("SHA256:"))
    }

    func testPrivateKeyHasMode600() throws {
        let runner = KeygenRunner()
        let result = try runner.run(request())
        let attrs = try FileManager.default.attributesOfItem(atPath: result.privateKeyPath)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.int16Value
        XCTAssertEqual(perms, 0o600)
    }

    func testCreatesMissingNestedDirWith700() throws {
        let nested = tmp.appendingPathComponent("deep/nested")
        let req = KeygenRequest(
            directory: nested, filename: "id_ed25519", algorithm: .ed25519,
            bits: .b3072, passphrase: "", comment: ""
        )
        _ = try KeygenRunner().run(req)
        let attrs = try FileManager.default.attributesOfItem(atPath: nested.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.int16Value
        XCTAssertEqual(perms, 0o700)
    }

    func testOverwriteProtection() throws {
        let runner = KeygenRunner()
        _ = try runner.run(request())
        XCTAssertThrowsError(try runner.run(request())) { error in
            guard case KeygenRunError.fileExists = error else {
                return XCTFail("expected fileExists, got \(error)")
            }
        }
    }

    func testBinaryMissing() {
        let runner = KeygenRunner(binaryPath: "/nonexistent/ssh-keygen")
        XCTAssertThrowsError(try runner.run(request())) { error in
            XCTAssertEqual(error as? KeygenRunError, .binaryMissing)
        }
    }

    func testResultIncludesPublicKeyContents() throws {
        let result = try KeygenRunner().run(request())
        XCTAssertTrue(result.publicKey.hasPrefix("ssh-ed25519 "))
        XCTAssertTrue(result.publicKey.contains("test@unit"))
    }

    func testResultIncludesPrivateKeyContents() throws {
        let result = try KeygenRunner().run(request())
        XCTAssertTrue(result.privateKey.contains("PRIVATE KEY"))
    }
}
