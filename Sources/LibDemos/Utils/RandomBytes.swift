//
//  File.swift
//
//
//  Created by ondemOS on 11/6/24.
//

import Clibdemos
import Foundation

#if canImport(Security)
  import Security
#endif

public func randomBytes(length: Int) throws -> Data {
  guard length >= 0 else { throw UtilsError.couldNotGenerateSecureRandomBytes }
  guard length > 0 else { return Data() }
  var data = Data(count: length)
  let success = data.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) -> Bool in
    #if canImport(Security)
      return SecRandomCopyBytes(kSecRandomDefault, length, buffer.baseAddress!) == errSecSuccess
    #else
      guard let size = UInt32(exactly: length) else { return false }
      return Clibdemos.random_bytes(size, buffer.bindMemory(to: UInt8.self).baseAddress) == 0
    #endif
  }
  guard success else { throw UtilsError.couldNotGenerateSecureRandomBytes }
  return data
}
