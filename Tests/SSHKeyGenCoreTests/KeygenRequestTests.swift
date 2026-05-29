import XCTest
@testable import SSHKeyGenCore

final class KeygenRequestTests: XCTestCase {
    let home = URL(fileURLWithPath: "/Users/tester")

    func makeValid(
        dir: String = "/Users/tester/.ssh",
        filename: String = "id_ed25519",
        algorithm: KeyAlgorithm = .ed25519,
        bits: RSABits = .b3072,
        pass: String = "",
        confirm: String = "",
        comment: String = ""
    ) -> Result<KeygenRequest, KeygenValidationError> {
        KeygenValidator.make(
            rawDirectory: dir, filename: filename, algorithm: algorithm,
            bits: bits, passphrase: pass, confirmPassphrase: confirm,
            comment: comment, homeDirectory: home
        )
    }

    func testValidEd25519Request() throws {
        let req = try makeValid().get()
        XCTAssertEqual(req.filename, "id_ed25519")
        XCTAssertEqual(req.algorithm, .ed25519)
    }

    func testEd25519ArgumentsOmitBits() throws {
        let req = try makeValid(comment: "me@host").get()
        XCTAssertEqual(req.arguments(), [
            "-t", "ed25519",
            "-f", "/Users/tester/.ssh/id_ed25519",
            "-C", "me@host",
            "-N", "",
            "-q",
        ])
    }

    func testRSAArgumentsIncludeBits() throws {
        let req = try makeValid(filename: "id_rsa", algorithm: .rsa, bits: .b4096).get()
        XCTAssertEqual(req.arguments(), [
            "-t", "rsa",
            "-b", "4096",
            "-f", "/Users/tester/.ssh/id_rsa",
            "-N", "",
            "-q",
        ])
    }

    func testCommentOmittedWhenEmpty() throws {
        let req = try makeValid(comment: "").get()
        XCTAssertFalse(req.arguments().contains("-C"))
    }

    func testEmptyFilenameRejected() {
        XCTAssertEqual(makeValid(filename: ""), .failure(.emptyFilename))
    }

    func testBadFilenameRejected() {
        XCTAssertEqual(makeValid(filename: "id key"), .failure(.invalidFilename))
        XCTAssertEqual(makeValid(filename: "../evil"), .failure(.invalidFilename))
    }

    func testPassphraseMismatchRejected() {
        XCTAssertEqual(makeValid(pass: "a", confirm: "b"), .failure(.passphraseMismatch))
    }

    func testPathTraversalRejected() {
        XCTAssertEqual(makeValid(dir: "/Users/tester/.ssh/../../etc"), .failure(.outsideHome))
    }

    func testOutsideHomeRejected() {
        XCTAssertEqual(makeValid(dir: "/etc/ssh"), .failure(.outsideHome))
    }

    func testNestedDirInsideHomeAllowed() throws {
        let req = try makeValid(dir: "/Users/tester/.ssh/work").get()
        XCTAssertEqual(req.directory.path, "/Users/tester/.ssh/work")
    }

    func testCommentWithNewlineRejected() {
        XCTAssertEqual(makeValid(comment: "line1\nid_rsa: forged"), .failure(.invalidComment))
    }

    func testSymlinkEscapingHomeRejected() throws {
        let fm = FileManager.default
        let realHome = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("home-\(UUID().uuidString)")
        let outside = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("outside-\(UUID().uuidString)")
        try fm.createDirectory(at: realHome.appendingPathComponent(".ssh"), withIntermediateDirectories: true)
        try fm.createDirectory(at: outside, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: realHome); try? fm.removeItem(at: outside) }

        // ~/.ssh/escape -> /tmp/outside-... (outside home)
        let link = realHome.appendingPathComponent(".ssh/escape")
        try fm.createSymbolicLink(at: link, withDestinationURL: outside)

        let result = KeygenValidator.make(
            rawDirectory: link.path, filename: "id_ed25519", algorithm: .ed25519,
            bits: .b3072, passphrase: "", confirmPassphrase: "", comment: "",
            homeDirectory: realHome
        )
        XCTAssertEqual(result, .failure(.outsideHome))
    }
}
