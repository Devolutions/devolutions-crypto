import {
  Ciphertext,
  CiphertextVersion,
  DataType,
  DerivationParameters,
  EncapsulatedKey,
  KdfEncryptedData,
  KdfEncryptedDataVersion,
  KeyDerivationVersion,
  KeyEncapsulationVersion,
  KeyPair,
  KeyVersion,
  PasswordHash,
  PasswordHashVersion,
  PrivateKey,
  PublicKey,
  SecretKey,
  SecretSharingVersion,
  Share,
  Signature,
  SignatureVersion,
  SigningKeyPair,
  SigningKeyVersion,
  SigningPublicKey,
  generateKeyPair,
  generateSecretKey,
  generateSigningKeyPair,
  Argon2Parameters,
  deriveSecretKeyArgon2,
  deriveSecretKeyPbkdf2,
  getPbkdf2DerivationParameters,
  getVersion,
  decrypt,
  encrypt,
  hashPassword,
  sign,
} from 'devolutions-crypto'
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

const encoder: TextEncoder = new TextEncoder()
const data = encoder.encode('this is a test')
const key = encoder.encode('0123456789abcdef0123456789abcdef')

describe('version', () => {
  test('ciphertext reports the stored version', () => {
    for (const version of [CiphertextVersion.V1, CiphertextVersion.V2]) {
      const ciphertext = Ciphertext.encrypt(data, key, undefined, version)
      assert.strictEqual(ciphertext.version(), version)
      assert.deepStrictEqual(ciphertext.decrypt(key), data)

      const parsed = Ciphertext.fromBytes(ciphertext.bytes)
      assert.strictEqual(parsed.version(), version)
      assert.strictEqual(getVersion(parsed.bytes, DataType.Ciphertext), version)
    }

    const latest = Ciphertext.encrypt(data, key)
    assert.notStrictEqual(latest.version(), CiphertextVersion.Latest)
  })

  test('ciphertext interoperates with the byte API', () => {
    const bytes = encrypt(data, key, undefined, CiphertextVersion.V2)
    const parsed = Ciphertext.fromBytes(bytes)
    assert.strictEqual(parsed.version(), CiphertextVersion.V2)
    assert.deepStrictEqual(parsed.decrypt(key), data)

    const created = Ciphertext.encrypt(data, key, undefined, CiphertextVersion.V2)
    assert.deepStrictEqual(decrypt(created.bytes, key), data)
  })

  test('ciphertext with aad and secret key', () => {
    const secret = generateSecretKey()
    const aad = encoder.encode('aad')
    const ciphertext = Ciphertext.encryptWithSecretKey(data, secret, aad)
    assert.deepStrictEqual(ciphertext.decryptWithSecretKey(secret, aad), data)
    assert.throws(() => ciphertext.decryptWithSecretKey(secret))
  })

  test('key pair exposes its keys as objects', () => {
    for (const version of [KeyVersion.V1, KeyVersion.V2]) {
      const pair = KeyPair.generate(version)
      assert.strictEqual(pair.version(), version)

      const publicKey = pair.getPublicKey()
      const privateKey = pair.getPrivateKey()
      assert.strictEqual(publicKey.version(), version)
      assert.strictEqual(privateKey.version(), version)
      assert.deepStrictEqual(publicKey.bytes, pair.public.bytes)
      assert.deepStrictEqual(privateKey.bytes, pair.private.bytes)

      assert.strictEqual(PublicKey.fromBytes(publicKey.bytes).version(), version)
      assert.strictEqual(PrivateKey.fromBytes(privateKey.bytes).version(), version)
      assert.strictEqual(getVersion(publicKey.bytes, DataType.Key), version)
    }

    assert.notStrictEqual(generateKeyPair().version(), KeyVersion.Latest)
  })

  test('asymmetric encryption with objects', () => {
    const pair = KeyPair.generate(KeyVersion.V1)
    const ciphertext = Ciphertext.encryptAsymmetric(data, pair.getPublicKey(), undefined, CiphertextVersion.V2)
    assert.strictEqual(ciphertext.version(), CiphertextVersion.V2)
    assert.deepStrictEqual(ciphertext.decryptAsymmetric(pair.getPrivateKey()), data)
  })

  test('key exchange with objects', () => {
    const alice = KeyPair.generate(KeyVersion.V1)
    const bob = KeyPair.generate(KeyVersion.V1)
    assert.deepStrictEqual(
      alice.getPrivateKey().mixKeyExchange(bob.getPublicKey()),
      bob.getPrivateKey().mixKeyExchange(alice.getPublicKey()),
    )
  })

  test('encapsulation with objects', () => {
    const pair = KeyPair.generate(KeyVersion.V2)
    const result = pair.getPublicKey().encapsulate()

    assert.strictEqual(result.version(), KeyEncapsulationVersion.V1)
    const encapsulated = result.getEncapsulatedKey()
    assert.strictEqual(encapsulated.version(), KeyEncapsulationVersion.V1)
    assert.strictEqual(EncapsulatedKey.fromBytes(encapsulated.bytes).version(), KeyEncapsulationVersion.V1)
    assert.deepStrictEqual(encapsulated.bytes, result.encapsulatedKey)

    const recovered = pair.getPrivateKey().decapsulate(encapsulated)
    assert.deepStrictEqual(recovered.bytes, result.secretKey.bytes)
  })

  test('secret key version', () => {
    const secret = SecretKey.generate(KeyVersion.V1)
    assert.strictEqual(secret.version(), KeyVersion.V1)
    assert.strictEqual(SecretKey.fromBytes(secret.bytes).version(), KeyVersion.V1)
  })

  test('signing key, public key and signature versions', () => {
    const pair = SigningKeyPair.fromBytes(generateSigningKeyPair(SigningKeyVersion.V1).bytes)
    assert.strictEqual(pair.version(), SigningKeyVersion.V1)

    const publicKey = SigningPublicKey.fromBytes(pair.public.bytes)
    assert.strictEqual(publicKey.version(), SigningKeyVersion.V1)

    const signature = pair.sign(data, SignatureVersion.V1)
    assert.strictEqual(signature.version(), SignatureVersion.V1)
    assert.strictEqual(signature.verify(data, publicKey), true)
    assert.strictEqual(signature.verify(encoder.encode('other'), publicKey), false)

    const parsed = Signature.fromBytes(signature.bytes)
    assert.strictEqual(parsed.version(), SignatureVersion.V1)
    assert.strictEqual(Signature.fromBytes(sign(data, pair)).version(), SignatureVersion.V1)
  })

  test('password hash versions', () => {
    const password = encoder.encode('password')

    for (const version of [PasswordHashVersion.V1, PasswordHashVersion.V2]) {
      const hash = PasswordHash.hash(password, version)
      assert.strictEqual(hash.version(), version)
      assert.strictEqual(hash.verify(password), true)
      assert.strictEqual(hash.verify(encoder.encode('wrong')), false)
      assert.strictEqual(PasswordHash.fromBytes(hash.bytes).version(), version)
    }

    assert.strictEqual(PasswordHash.fromBytes(hashPassword(password)).verify(password), true)
  })

  test('share versions', () => {
    const shares = Share.generate(5, 3, 32)
    assert.strictEqual(shares.length, 5)
    for (const share of shares) {
      assert.strictEqual(share.version(), SecretSharingVersion.V1)
      assert.strictEqual(Share.fromBytes(share.bytes).version(), SecretSharingVersion.V1)
    }

    const secretA = Share.join([shares[0], shares[2], shares[4]].map((s) => Share.fromBytes(s.bytes)))
    const secretB = Share.join([shares[1], shares[3], shares[4]].map((s) => Share.fromBytes(s.bytes)))
    assert.strictEqual(secretA.length, 32)
    assert.deepStrictEqual(secretA, secretB)
  })

  test('derivation parameters and kdf encrypted data versions', () => {
    const parameters = DerivationParameters.fromBytes(getPbkdf2DerivationParameters(10))
    assert.strictEqual(parameters.version(), KeyDerivationVersion.V1)

    const password = encoder.encode('password')
    const blob = KdfEncryptedData.encrypt(data, password, parameters)
    assert.strictEqual(blob.version(), KdfEncryptedDataVersion.V1)
    assert.deepStrictEqual(blob.decrypt(password), data)

    const parsed = KdfEncryptedData.fromBytes(blob.bytes)
    assert.strictEqual(parsed.version(), KdfEncryptedDataVersion.V1)
    assert.deepStrictEqual(parsed.decrypt(password), data)
  })

  test('getVersion rejects invalid input', () => {
    const bytes = Ciphertext.encrypt(data, key, undefined, CiphertextVersion.V2).bytes

    assert.throws(() => getVersion(bytes, DataType.PasswordHash))
    assert.throws(() => getVersion(new Uint8Array(4), DataType.Ciphertext))
    assert.throws(() => getVersion(new Uint8Array(8), DataType.Ciphertext))
    assert.throws(() => Ciphertext.fromBytes(new Uint8Array(8)))
  })

  test('getVersion reads every data type', () => {
    const password = encoder.encode('password')
    const parameters = getPbkdf2DerivationParameters(10)
    const signingPair = SigningKeyPair.fromBytes(generateSigningKeyPair(SigningKeyVersion.V1).bytes)
    const encapsulated = KeyPair.generate(KeyVersion.V2).getPublicKey().encapsulate().getEncapsulatedKey()
    const blob = KdfEncryptedData.encrypt(data, password, DerivationParameters.fromBytes(parameters))

    assert.strictEqual(getVersion(signingPair.bytes, DataType.SigningKey), SigningKeyVersion.V1)
    assert.strictEqual(getVersion(signingPair.public.bytes, DataType.SigningKey), SigningKeyVersion.V1)
    assert.strictEqual(getVersion(signingPair.sign(data).bytes, DataType.Signature), SignatureVersion.V1)
    assert.strictEqual(getVersion(Share.generate(3, 2, 32)[0].bytes, DataType.Share), SecretSharingVersion.V1)
    assert.strictEqual(getVersion(hashPassword(password), DataType.PasswordHash), PasswordHashVersion.V2)
    assert.strictEqual(getVersion(PasswordHash.hash(password, PasswordHashVersion.V1).bytes, DataType.PasswordHash), PasswordHashVersion.V1)
    assert.strictEqual(getVersion(parameters, DataType.KeyDerivation), KeyDerivationVersion.V1)
    assert.strictEqual(getVersion(blob.bytes, DataType.KdfEncryptedData), KdfEncryptedDataVersion.V1)
    assert.strictEqual(getVersion(encapsulated.bytes, DataType.EncapsulatedKey), KeyEncapsulationVersion.V1)
    assert.strictEqual(getVersion(generateSecretKey().bytes, DataType.Key), KeyVersion.V1)
  })

  test('getVersion rejects data types that do not apply', () => {
    assert.throws(() => getVersion(Ciphertext.encrypt(data, key).bytes, DataType.None))
    assert.throws(() => getVersion(Ciphertext.encrypt(data, key).bytes, DataType.Share))
    assert.throws(() => getVersion(new Uint8Array(0), DataType.Key))
  })

  test('fromBytes rejects invalid input for every class', () => {
    const password = encoder.encode('password')
    const wrongType = Ciphertext.encrypt(data, key).bytes
    const wrongTypeForCiphertext = hashPassword(password)

    const parsers: Array<[string, (bytes: Uint8Array) => unknown]> = [
      ['PublicKey', (b) => PublicKey.fromBytes(b)],
      ['PrivateKey', (b) => PrivateKey.fromBytes(b)],
      ['SecretKey', (b) => SecretKey.fromBytes(b)],
      ['SigningKeyPair', (b) => SigningKeyPair.fromBytes(b)],
      ['SigningPublicKey', (b) => SigningPublicKey.fromBytes(b)],
      ['DerivationParameters', (b) => DerivationParameters.fromBytes(b)],
      ['EncapsulatedKey', (b) => EncapsulatedKey.fromBytes(b)],
      ['Signature', (b) => Signature.fromBytes(b)],
      ['PasswordHash', (b) => PasswordHash.fromBytes(b)],
      ['Share', (b) => Share.fromBytes(b)],
      ['KdfEncryptedData', (b) => KdfEncryptedData.fromBytes(b)],
    ]

    for (const [name, parse] of parsers) {
      assert.throws(() => parse(new Uint8Array(0)), undefined, name + ' accepted empty input')
      assert.throws(() => parse(new Uint8Array(8)), undefined, name + ' accepted a zeroed header')
      assert.throws(() => parse(wrongType), undefined, name + ' accepted ciphertext bytes')
    }

    assert.throws(() => Ciphertext.fromBytes(new Uint8Array(0)))
    assert.throws(() => Ciphertext.fromBytes(wrongTypeForCiphertext))
  })

  test('DerivationParameters.derive reproduces the derived key', () => {
    const password = encoder.encode('password')

    const pbkdf2 = deriveSecretKeyPbkdf2(password, 10)
    assert.deepStrictEqual(pbkdf2.parameters.derive(password).bytes, pbkdf2.secretKey.bytes)
    const pbkdf2Restored = DerivationParameters.fromBytes(pbkdf2.parameters.bytes)
    assert.deepStrictEqual(pbkdf2Restored.derive(password).bytes, pbkdf2.secretKey.bytes)
    assert.notDeepStrictEqual(pbkdf2Restored.derive(encoder.encode('other')).bytes, pbkdf2.secretKey.bytes)

    const argon2 = deriveSecretKeyArgon2(password, new Argon2Parameters())
    assert.deepStrictEqual(argon2.parameters.derive(password).bytes, argon2.secretKey.bytes)
    const argon2Restored = DerivationParameters.fromBytes(argon2.parameters.bytes)
    assert.deepStrictEqual(argon2Restored.derive(password).bytes, argon2.secretKey.bytes)
    assert.strictEqual(argon2Restored.derive(password).version(), KeyVersion.V1)
  })

  test('fromBytes rejects key bytes of another key type', () => {
    const keyPair = KeyPair.generate()
    assert.throws(() => SecretKey.fromBytes(keyPair.getPrivateKey().bytes))
    assert.throws(() => SigningPublicKey.fromBytes(SigningKeyPair.generate().bytes))
  })

  test('Share.join consumes its inputs', () => {
    const shares = Share.generate(5, 3, 32)
    const tooFew = [shares[0], shares[1]]
    assert.throws(() => Share.join(tooFew))
    for (const share of tooFew) {
      assert.throws(() => share.bytes)
    }
    assert.strictEqual(shares[2].version(), SecretSharingVersion.V1)
  })
})
