import DevolutionsCryptoSwift
import XCTest

class ObjectsTests: XCTestCase {
  func testCiphertextReportsTheStoredVersion() throws {
    let key = try generateKey()
    let data = Data("data".utf8)

    for version in [CiphertextVersion.v1, CiphertextVersion.v2] {
      let ciphertext = try Ciphertext.encrypt(data: data, key: key, aad: nil, version: version)
      XCTAssertEqual(ciphertext.version(), version)
      XCTAssertEqual(try ciphertext.decrypt(key: key), data)
      XCTAssertEqual(try Ciphertext.fromBytes(data: ciphertext.toBytes()).version(), version)
    }
  }

  func testCiphertextAad() throws {
    let key = try generateKey()
    let data = Data("data".utf8)
    let ciphertext = try Ciphertext.encrypt(data: data, key: key, aad: Data("aad".utf8))

    XCTAssertEqual(try ciphertext.decrypt(key: key, aad: Data("aad".utf8)), data)
    XCTAssertThrowsError(try ciphertext.decrypt(key: key))
  }

  func testKeyPairObjects() throws {
    let keyPair = KeyPair.generate(version: .v2)
    let publicKey = keyPair.getPublicKey()
    let privateKey = keyPair.getPrivateKey()
    let data = Data("data".utf8)

    XCTAssertEqual(keyPair.version(), .v2)
    XCTAssertEqual(publicKey.version(), .v2)
    XCTAssertEqual(privateKey.version(), .v2)

    let ciphertext = try Ciphertext.encryptAsymmetric(
      data: data, key: publicKey, aad: nil, version: .v3)
    let stored = ciphertext.toBytes()
    XCTAssertEqual(try getVersion(data: stored, dataType: .ciphertext), 3)

    let loaded = try Ciphertext.fromBytes(data: stored)
    XCTAssertEqual(loaded.version(), .v3)
    XCTAssertEqual(
      try loaded.decryptAsymmetric(key: PrivateKey.fromBytes(data: privateKey.toBytes())), data)
  }

  func testEncapsulation() throws {
    let keyPair = KeyPair.generate(version: .v2)
    let result = try keyPair.getPublicKey().encapsulate()
    let encapsulatedKey = result.getEncapsulatedKey()

    XCTAssertEqual(encapsulatedKey.version(), .v1)
    let recovered = try keyPair.getPrivateKey().decapsulate(
      encapsulatedKey: EncapsulatedKey.fromBytes(data: encapsulatedKey.toBytes()))
    XCTAssertEqual(recovered.toBytes(), result.getSecretKey().toBytes())
  }

  func testSigningObjects() throws {
    let signer = SigningKeyPair.generate()
    let publicKey = signer.getPublicKey()
    XCTAssertEqual(signer.getPrivateKey(), signer.toBytes())
    XCTAssertEqual(try SigningKeyPair.fromBytes(data: signer.toBytes()).version(), .v1)

    let signature = signer.sign(data: Data("data".utf8))

    XCTAssertEqual(signer.version(), .v1)
    XCTAssertEqual(publicKey.version(), .v1)
    XCTAssertEqual(signature.version(), .v1)
    XCTAssertTrue(signature.verify(data: Data("data".utf8), publicKey: publicKey))
    XCTAssertFalse(signature.verify(data: Data("other".utf8), publicKey: publicKey))
    XCTAssertTrue(
      try Signature.fromBytes(data: signature.toBytes()).verify(
        data: Data("data".utf8), publicKey: SigningPublicKey.fromBytes(data: publicKey.toBytes())))
  }

  func testPasswordHash() throws {
    let password = Data("password".utf8)
    let hash = try PasswordHash.hash(password: password)

    XCTAssertEqual(hash.version(), .v2)
    XCTAssertTrue(hash.verify(password: password))
    XCTAssertFalse(hash.verify(password: Data("wrong".utf8)))
    XCTAssertTrue(try PasswordHash.fromBytes(data: hash.toBytes()).verify(password: password))
  }

  func testShares() throws {
    let shares = try generateShares(nShares: 5, threshold: 3)

    XCTAssertEqual(shares.count, 5)
    for share in shares {
      XCTAssertEqual(try Share.fromBytes(data: share.toBytes()).version(), .v1)
    }

    let secretA = try joinSharesObjects(shares: [shares[0], shares[2], shares[4]])
    let secretB = try joinSharesObjects(shares: [shares[1], shares[3], shares[4]])
    XCTAssertEqual(secretA, secretB)
  }

  func testDerivationParametersAndKdfEncryptedData() throws {
    let password = Data("password".utf8)
    let result = try deriveSecretKeyPbkdf2(key: password, iterations: 10)
    let parameters = try DerivationParameters.fromBytes(data: result.parameters)

    XCTAssertEqual(parameters.version(), .v1)
    XCTAssertEqual(try parameters.derive(password: password).toBytes(), result.secretKey)

    let blob = try KdfEncryptedData.encrypt(
      data: Data("data".utf8), password: password, parameters: parameters, aad: Data("aad".utf8))
    XCTAssertEqual(blob.version(), .v1)
    XCTAssertEqual(
      try KdfEncryptedData.fromBytes(data: blob.toBytes()).decrypt(
        password: password, aad: Data("aad".utf8)),
      Data("data".utf8))
  }

  func testSharesRejectInvalidInput() throws {
    XCTAssertThrowsError(try generateShares(nShares: 3, threshold: 5))
    XCTAssertThrowsError(try joinSharesObjects(shares: []))
  }

  func testGetVersionRejectsInvalidInput() throws {
    let stored = try Ciphertext.encrypt(data: Data("data".utf8), key: generateKey()).toBytes()

    XCTAssertThrowsError(try getVersion(data: stored, dataType: .passwordHash))
    XCTAssertThrowsError(try getVersion(data: Data(), dataType: .ciphertext))
    XCTAssertThrowsError(try PublicKey.fromBytes(data: stored))
    XCTAssertThrowsError(try Share.fromBytes(data: Data(count: 8)))
  }
}
