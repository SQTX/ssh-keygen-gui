import Foundation
import CryptoKit

public enum RegistryCryptoError: Error, Equatable {
    case sealFailed
    case decryptionFailed
}

public struct RegistryCrypto {
    private let key: SymmetricKey

    public init(key: SymmetricKey) {
        self.key = key
    }

    public func seal(_ plaintext: Data) throws -> Data {
        do {
            let box = try AES.GCM.seal(plaintext, using: key)
            guard let combined = box.combined else { throw RegistryCryptoError.sealFailed }
            return combined
        } catch let e as RegistryCryptoError {
            throw e
        } catch {
            throw RegistryCryptoError.sealFailed
        }
    }

    public func open(_ data: Data) throws -> Data {
        do {
            let box = try AES.GCM.SealedBox(combined: data)
            return try AES.GCM.open(box, using: key)
        } catch {
            throw RegistryCryptoError.decryptionFailed
        }
    }
}
