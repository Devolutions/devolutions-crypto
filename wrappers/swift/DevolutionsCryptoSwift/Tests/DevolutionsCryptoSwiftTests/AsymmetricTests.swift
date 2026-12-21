import DevolutionsCryptoSwift
import XCTest

class AsymmetricTests: XCTestCase {

  func testGenerateKeypair() {
    let keypair = generateKeypair()

    XCTAssertFalse(keypair.getPublicKey().toBytes().isEmpty)
    XCTAssertFalse(keypair.getPrivateKey().toBytes().isEmpty)
    XCTAssertNotEqual(keypair.getPrivateKey().toBytes(), keypair.getPublicKey().toBytes())
  }

  func testEncryptDecryptAsymmetric() throws {
    let data = Data("This is some test data".utf8)
    let keypair = generateKeypair()

    let encrypted = try encryptAsymmetric(data: data, key: keypair.getPublicKey().toBytes())
    let decrypted = try decryptAsymmetric(data: encrypted, key: keypair.getPrivateKey().toBytes())

    XCTAssertFalse(data.elementsEqual(encrypted))
    XCTAssertEqual(data, decrypted)
  }

  func testEncryptDecryptAsymmetricWithAad() throws {
    let data = Data("This is some test data".utf8)
    let aad = Data("This is some public data".utf8)
    let keypair = generateKeypair()

    let encrypted = try encryptAsymmetricWithAad(data: data, key: keypair.getPublicKey().toBytes(), aad: aad)
    let decrypted = try decryptAsymmetricWithAad(data: encrypted, key: keypair.getPrivateKey().toBytes(), aad: aad)

    XCTAssertFalse(data.elementsEqual(encrypted))
    XCTAssertEqual(data, decrypted)
  }

  func testEncryptDecryptAsymmetricWithWrongAad() throws {
    let data = Data("This is some test data".utf8)
    let aad = Data("This is some public data".utf8)
    let wrongAad = Data("this is some public data".utf8)
    let keypair = generateKeypair()

    let encrypted = try encryptAsymmetricWithAad(data: data, key: keypair.getPublicKey().toBytes(), aad: aad)

    XCTAssertThrowsError(
      try decryptAsymmetricWithAad(data: encrypted, key: keypair.getPrivateKey().toBytes(), aad: wrongAad)
    ) { error in
      XCTAssertTrue(error is DevolutionsCryptoError)
    }
  }

  func testMixKeyExchange() throws {
    let bobKeypair = generateKeypair()
    let aliceKeypair = generateKeypair()

    let bobShared = try mixKeyExchange(
      privateKey: bobKeypair.getPrivateKey().toBytes(), publicKey: aliceKeypair.getPublicKey().toBytes())
    let aliceShared = try mixKeyExchange(
      privateKey: aliceKeypair.getPrivateKey().toBytes(), publicKey: bobKeypair.getPublicKey().toBytes())

    XCTAssertEqual(bobShared.count, 32)
    XCTAssertNotEqual(bobShared, Data(repeating: UInt8(0), count: 32))
    XCTAssertEqual(bobShared, aliceShared)
  }

  func testMixKeyExchangeNotEquals() throws {
    let bobKeypair = generateKeypair()
    let aliceKeypair = generateKeypair()
    let eveKeypair = generateKeypair()

    let bobAliceShared = try mixKeyExchange(
      privateKey: bobKeypair.getPrivateKey().toBytes(), publicKey: aliceKeypair.getPublicKey().toBytes())
    let aliceBobShared = try mixKeyExchange(
      privateKey: aliceKeypair.getPrivateKey().toBytes(), publicKey: bobKeypair.getPublicKey().toBytes())

    let eveBobShared = try mixKeyExchange(
      privateKey: eveKeypair.getPrivateKey().toBytes(), publicKey: bobKeypair.getPublicKey().toBytes())
    let eveAliceShared = try mixKeyExchange(
      privateKey: eveKeypair.getPrivateKey().toBytes(), publicKey: aliceKeypair.getPublicKey().toBytes())

    XCTAssertNotEqual(eveBobShared, bobAliceShared)
    XCTAssertNotEqual(eveBobShared, aliceBobShared)
    XCTAssertNotEqual(eveAliceShared, bobAliceShared)
    XCTAssertNotEqual(eveAliceShared, aliceBobShared)
  }
}
