import XCTest
import CryptoKit
@testable import SSHKeyGenCore

final class RegistryCryptoTests: XCTestCase {
    func testSealOpenRoundTrip() throws {
        let crypto = RegistryCrypto(key: SymmetricKey(size: .bits256))
        let plaintext = Data("id_ed25519: work\nid_rsa: backup".utf8)
        let sealed = try crypto.seal(plaintext)
        XCTAssertNotEqual(sealed, plaintext)
        let opened = try crypto.open(sealed)
        XCTAssertEqual(opened, plaintext)
    }

    func testOpenTamperedDataThrows() throws {
        let crypto = RegistryCrypto(key: SymmetricKey(size: .bits256))
        var sealed = try crypto.seal(Data("secret".utf8))
        sealed[sealed.count - 1] ^= 0xFF // flip a tag byte
        XCTAssertThrowsError(try crypto.open(sealed)) { error in
            XCTAssertEqual(error as? RegistryCryptoError, .decryptionFailed)
        }
    }

    func testWrongKeyThrows() throws {
        let sealed = try RegistryCrypto(key: SymmetricKey(size: .bits256))
            .seal(Data("secret".utf8))
        let other = RegistryCrypto(key: SymmetricKey(size: .bits256))
        XCTAssertThrowsError(try other.open(sealed)) { error in
            XCTAssertEqual(error as? RegistryCryptoError, .decryptionFailed)
        }
    }
}
