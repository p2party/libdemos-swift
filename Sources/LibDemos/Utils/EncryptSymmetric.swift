//
//  EncryptSymmetric.swift
//
//
//  Created by ondemOS on 14/6/24.
//

import Clibdemos
import Foundation

public func encryptSymmetric(message: Data, symmetricKey: Data, additionalData: Data) throws -> Data
{
  guard symmetricKey.count == 32 else { throw EncryptionError.incorrectSymmetricKeySize }

  var encrypted = [UInt8](repeating: 0, count: 12 + message.count + 16)

  let res = encrypt_chachapoly_symmetric(
    UInt32(message.count),
    [UInt8](message),
    [UInt8](symmetricKey),
    UInt32(additionalData.count),
    [UInt8](additionalData),
    &encrypted
  )

  guard res == 0 else { throw EncryptionError.symmetricEncryptionError(response: Int(res)) }

  return Data(encrypted)
}
