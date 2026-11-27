//
//  DecryptSymmetric.swift
//
//
//  Created by ondemOS on 14/6/24.
//

import Clibdemos
import Foundation

public func decryptSymmetric(encrypted: Data, symmetricKey: Data, additionalData: Data) throws
  -> Data
{
  guard symmetricKey.count == 32 else { throw EncryptionError.incorrectSymmetricKeySize }

  guard encrypted.count >= 12 + 16 else { throw EncryptionError.incorrectEncryptedSize }

  var decrypted = [UInt8](repeating: 0, count: encrypted.count - 12 - 16)

  let res = decrypt_chachapoly_symmetric(
    UInt32(encrypted.count),
    [UInt8](encrypted),
    [UInt8](symmetricKey),
    UInt32(additionalData.count),
    [UInt8](additionalData),
    &decrypted
  )

  guard res == 0 else { throw EncryptionError.symmetricDecryptionError(response: Int(res)) }

  return Data(decrypted)
}
