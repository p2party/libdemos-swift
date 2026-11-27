//
//  DecryptAsymmetric.swift
//
//
//  Created by ondemOS on 14/6/24.
//

import Clibdemos
import Foundation

public func decryptAsymmetric(
  encrypted: Data,
  senderPublicKey: Data,
  receiverSecretKey: Data,
  additionalData: Data
) throws -> Data {
  guard senderPublicKey.count == 32 else { throw EncryptionError.incorrectPublicKeySize }

  guard receiverSecretKey.count == 64 else { throw EncryptionError.incorrectSecretKeySize }

  guard encrypted.count >= 12 + 16 else { throw EncryptionError.incorrectEncryptedSize }

  var decrypted = [UInt8](repeating: 0, count: encrypted.count - 12 - 16)

  let res = decrypt_chachapoly_asymmetric(
    UInt32(encrypted.count),
    [UInt8](encrypted),
    [UInt8](senderPublicKey),
    [UInt8](receiverSecretKey),
    UInt32(additionalData.count),
    [UInt8](additionalData),
    &decrypted
  )

  guard res == 0 else { throw EncryptionError.decryptionError(response: Int(res)) }

  return Data(decrypted)
}
