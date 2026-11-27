//
//  KeyPair.swift
//
//
//  Created by ondemOS on 12/6/24.
//

import Clibdemos
import Foundation

#if canImport(CryptoKit)
  import CryptoKit
#endif

public struct SignKeyPair {
  public let secretKey: Data
  public let publicKey: Data

  public init(secretKey: Data, publicKey: Data) {
    self.secretKey = secretKey
    self.publicKey = publicKey
  }
}

public func keyPair() throws -> SignKeyPair {
  #if canImport(CryptoKit)
    if #available(iOS 13.0, macOS 10.15, *) {
      let privateKey = Curve25519.Signing.PrivateKey()
      return SignKeyPair(
        secretKey: privateKey.rawRepresentation + privateKey.publicKey.rawRepresentation,
        publicKey: privateKey.publicKey.rawRepresentation
      )
    }
  #endif
  var publicKey = [UInt8](repeating: 0, count: 32)
  var secretKey = [UInt8](repeating: 0, count: 64)
  let result = Clibdemos.keypair(&publicKey, &secretKey)
  guard result == 0 else { throw UtilsError.couldNotGenerateEd25519KeyPair(error: Int(result)) }
  return SignKeyPair(secretKey: Data(secretKey), publicKey: Data(publicKey))
}

public func keyPairFromSeed(seed: Data) throws -> SignKeyPair {
  guard seed.count == 32 else { throw EncryptionError.incorrectSecretKeySize }
  var publicKey = [UInt8](repeating: 0, count: 32)
  var secretKey = [UInt8](repeating: 0, count: 64)
  let result = Clibdemos.keypair_from_seed(&publicKey, &secretKey, [UInt8](seed))
  guard result == 0 else { throw UtilsError.couldNotGenerateEd25519KeyPair(error: Int(result)) }
  return SignKeyPair(secretKey: Data(secretKey), publicKey: Data(publicKey))
}

public func sign(data: Data, secretKey: Data) throws -> Data {
  guard secretKey.count == 64 else { throw EncryptionError.incorrectSecretKeySize }
  #if canImport(CryptoKit)
    if #available(iOS 13.0, macOS 10.15, *) {
      let key = try Curve25519.Signing.PrivateKey(rawRepresentation: secretKey.prefix(32))
      return try key.signature(for: data)
    }
  #endif
  guard let length = Int32(exactly: data.count) else { throw UtilsError.couldNotGenerateSignature(error: -1) }
  var signature = [UInt8](repeating: 0, count: 64)
  let result = data.withUnsafeBytes { bytes in
    Clibdemos.sign(length, bytes.bindMemory(to: UInt8.self).baseAddress, [UInt8](secretKey), &signature)
  }
  guard result == 0 else { throw UtilsError.couldNotGenerateSignature(error: Int(result)) }
  return Data(signature)
}

public func verify(data: Data, signature: Data, publicKey: Data) throws -> Bool {
  guard publicKey.count == 32 else { throw EncryptionError.incorrectPublicKeySize }
  guard signature.count == 64 else { throw EncryptionError.incorrectSignatureSize }
  #if canImport(CryptoKit)
    if #available(iOS 13.0, macOS 10.15, *) {
      let key = try Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
      return key.isValidSignature(signature, for: data)
    }
  #endif
  guard let length = Int32(exactly: data.count) else { return false }
  return data.withUnsafeBytes { bytes in
    Clibdemos.verify(length, bytes.bindMemory(to: UInt8.self).baseAddress, [UInt8](publicKey), [UInt8](signature)) == 0
  }
}
