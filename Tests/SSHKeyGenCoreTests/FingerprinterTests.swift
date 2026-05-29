import XCTest
@testable import SSHKeyGenCore

final class FingerprinterTests: XCTestCase {
    var tmp: URL!

    override func setUpWithError() throws {
        tmp = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("fp-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tmp)
    }

    func testFingerprintOfGeneratedKey() throws {
        let req = KeygenRequest(
            directory: tmp, filename: "id_ed25519", algorithm: .ed25519,
            bits: .b3072, passphrase: "", comment: "fp@test"
        )
        _ = try KeygenRunner().run(req)

        let fp = Fingerprinter().fingerprint(ofPublicKeyAt: req.publicKeyURL.path)
        XCTAssertNotNil(fp)
        XCTAssertTrue(fp!.hasPrefix("SHA256:"))
    }

    func testMissingFileReturnsNil() {
        let fp = Fingerprinter().fingerprint(ofPublicKeyAt: tmp.appendingPathComponent("nope.pub").path)
        XCTAssertNil(fp)
    }
}
