import Foundation
import XCTest

@testable import LibDemos

final class UtilsTests: XCTestCase {
  func testNativeBindingCompatibility() throws {
    let message = Data("libdemos public compatibility fixture".utf8)
    let seed = try argon2(str: message, salt: Data(0..<16))
    let pair = try keyPairFromSeed(seed: seed)
    let hex = pair.publicKey.map { String(format: "%02x", $0) }.joined()
    XCTAssertEqual(hex, "ff71c727e1968823238b162d2ce04d2010621d9cf154c64373afa62fd66206b0")
    XCTAssertThrowsError(try keyPairFromSeed(seed: Data([1])))
    let signature = try sign(data: Data(), secretKey: pair.secretKey)
    XCTAssertTrue(try verify(data: Data(), signature: signature, publicKey: pair.publicKey))
    XCTAssertFalse(try verify(data: Data([1]), signature: signature, publicKey: pair.publicKey))
    let key = Data(repeating: 3, count: 32)
    let byte = Data([7])
    let encrypted = try encryptSymmetric(message: byte, symmetricKey: key, additionalData: Data())
    XCTAssertEqual(try decryptSymmetric(encrypted: encrypted, symmetricKey: key, additionalData: Data()), byte)
    XCTAssertEqual(try randomBytes(length: 0), Data())
    XCTAssertThrowsError(try randomBytes(length: -1))
  }

  func testRandomBytes() {
    do {
      let data1 = try randomBytes(length: 10)
      let data2 = try randomBytes(length: 10)

      XCTAssertNotEqual(data1, data2)
    }
    catch { XCTFail("ERROR: \(error)") }
  }

  func testSha512() {
    do {
      let data = try randomBytes(length: 100)
      let hash1 = try SHA512(data: data)
      let hash2 = try SHA512(data: data)

      XCTAssertEqual(hash1, hash2)
    }
    catch { XCTFail("ERROR: \(error)") }
  }

  func testMnemonic() {
    do {
      let strength = 128
      let mnemonic1 = try generateMnemonic()
      let mnemonic2 = try generateMnemonic(strength: strength)
      let mnemonic3 = try generateMnemonic(strength: strength * 2)

      XCTAssertNotEqual(mnemonic1, mnemonic2)
      XCTAssertEqual(mnemonic1.count, mnemonic2.count)
      XCTAssertEqual(mnemonic1.count, 12)
      XCTAssertEqual(mnemonic3.count, mnemonic1.count * 2)

      let validation = validateMnemonic(mnemonic: mnemonic1)
      XCTAssertTrue(validation)
    }
    catch { XCTFail("ERROR: \(error)") }
  }

  func testEd25519() {
    do {
      let keypair = try keyPair()
      let randomMessage = try randomBytes(length: 12)
      let signature = try sign(data: randomMessage, secretKey: keypair.secretKey)
      let verifySig = try verify(
        data: randomMessage,
        signature: signature,
        publicKey: keypair.publicKey
      )

      XCTAssertTrue(verifySig)

      let keypair1 = try keyPair()
      let verifyWrong = try verify(
        data: randomMessage,
        signature: signature,
        publicKey: keypair1.publicKey
      )

      XCTAssertFalse(verifyWrong)
    }
    catch { XCTFail("ERROR: \(error)") }
  }

  func testMnemonicSignVerify() {
    do {
      let mnemonic = try generateMnemonic()
      let password = "hello   libdemos"
      let keypair = try keyPairFromMnemonic(words: mnemonic, password: password)

      let randomMessage = try randomBytes(length: 12)
      let signature = try sign(data: randomMessage, secretKey: keypair.secretKey)
      let verifySig = try verify(
        data: randomMessage,
        signature: signature,
        publicKey: keypair.publicKey
      )

      XCTAssertTrue(verifySig)

      let keypair1 = try keyPairFromMnemonic(words: mnemonic, password: String(password.suffix(5)))
      let verifyWrong = try verify(
        data: randomMessage,
        signature: signature,
        publicKey: keypair1.publicKey
      )

      XCTAssertFalse(verifyWrong)

      let keypair2 = try keyPairFromMnemonic(words: mnemonic, password: password)
      let verifyRight = try verify(
        data: randomMessage,
        signature: signature,
        publicKey: keypair2.publicKey
      )

      XCTAssertTrue(verifyRight)
    }
    catch { XCTFail("ERROR: \(error)") }
  }

  func testRandomSelection() {
    do {
      let min = 50
      let max = 5000
      let randomNumber = try randomNumberInRange(min: min, max: max)
      let anotherRandomNumber = try randomNumberInRange(min: min, max: max)

      XCTAssertTrue(randomNumber != anotherRandomNumber)

      let randomArray = try randomBytes(length: max)
      let shuffled = try arrayRandomShuffle(array: randomArray)

      XCTAssertNotEqual(randomArray, shuffled)

      let shuffled2 = try arrayRandomShuffle(array: randomArray)

      XCTAssertNotEqual(shuffled, shuffled2)

      let subset1 = try arrayRandomSubset(array: randomArray, elements: min)
      let subset2 = try arrayRandomSubset(array: randomArray, elements: min)

      XCTAssertEqual(subset1.count, min)
      XCTAssertEqual(subset2.count, min)
      XCTAssertNotEqual(subset1, subset2)
    }
    catch { XCTFail("ERROR: \(error)") }
  }

  func testAsymmetricEncryption() {
    do {
      let message = try randomBytes(length: 100)

      let keypair1 = try keyPair()
      let keypair2 = try keyPair()

      let additional = try randomBytes(length: 64)

      let encrypted = try encryptAsymmetric(
        message: message,
        receiverPublicKey: keypair1.publicKey,
        senderSecretKey: keypair2.secretKey,
        additionalData: additional
      )

      let decrypted = try decryptAsymmetric(
        encrypted: encrypted,
        senderPublicKey: keypair2.publicKey,
        receiverSecretKey: keypair1.secretKey,
        additionalData: additional
      )

      XCTAssertEqual(decrypted, message)
    }
    catch { XCTFail("ERROR: \(error)") }
  }

  func testSymmetricEncryption() {
    do {
      let message = try randomBytes(length: 100)

      let symmetricKey = try randomBytes(length: 32)

      //      let keypair1 = try keyPair()
      //      let keypair2 = try keyPair()

      let additional = try randomBytes(length: 64)

      let encrypted = try encryptSymmetric(
        message: message,
        symmetricKey: symmetricKey,
        additionalData: additional
      )

      let decrypted = try decryptSymmetric(
        encrypted: encrypted,
        symmetricKey: symmetricKey,
        additionalData: additional
      )

      XCTAssertEqual(decrypted, message)
    }
    catch { XCTFail("ERROR: \(error)") }
  }
}
