import unittest
import devolutions_crypto
from devolutions_crypto import (
    Ciphertext,
    CiphertextVersion,
    DataType,
    DerivationParameters,
    DevolutionsCryptoError,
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
)


class TestObjects(unittest.TestCase):
    def test_ciphertext_versions(self):
        key = devolutions_crypto.generate_key()
        for version in (CiphertextVersion.V1, CiphertextVersion.V2):
            ciphertext = Ciphertext.encrypt(b"data", key, None, version)
            self.assertEqual(ciphertext.version(), version)
            self.assertEqual(ciphertext.decrypt(key), b"data")

            parsed = Ciphertext.from_bytes(ciphertext.to_bytes())
            self.assertEqual(parsed.version(), version)

        self.assertNotEqual(Ciphertext.encrypt(b"data", key).version(), CiphertextVersion.LATEST)

    def test_ciphertext_aad(self):
        key = devolutions_crypto.generate_key()
        ciphertext = Ciphertext.encrypt(b"data", key, b"aad")
        self.assertEqual(ciphertext.decrypt(key, b"aad"), b"data")
        with self.assertRaises(DevolutionsCryptoError):
            ciphertext.decrypt(key)

    def test_secret_key_ciphertext(self):
        secret_key = SecretKey.generate()
        self.assertEqual(secret_key.version(), KeyVersion.V1)
        ciphertext = Ciphertext.encrypt_with_secret_key(b"data", secret_key)
        self.assertEqual(ciphertext.decrypt_with_secret_key(SecretKey.from_bytes(secret_key.to_bytes())), b"data")

    def test_key_pair_objects(self):
        key_pair = KeyPair.generate(KeyVersion.V2)
        public_key = key_pair.get_public_key()
        private_key = key_pair.get_private_key()

        self.assertEqual(key_pair.version(), KeyVersion.V2)
        self.assertEqual(public_key.version(), KeyVersion.V2)
        self.assertEqual(private_key.version(), KeyVersion.V2)

        ciphertext = Ciphertext.encrypt_asymmetric(b"data", public_key, None, CiphertextVersion.V3)
        stored = ciphertext.to_bytes()
        self.assertEqual(devolutions_crypto.get_version(stored, DataType.CIPHERTEXT), 3)

        loaded = Ciphertext.from_bytes(stored)
        self.assertEqual(loaded.version(), CiphertextVersion.V3)
        self.assertEqual(loaded.decrypt_asymmetric(PrivateKey.from_bytes(private_key.to_bytes())), b"data")

        self.assertEqual(PublicKey.from_bytes(public_key.to_bytes()).version(), KeyVersion.V2)

    def test_encapsulation(self):
        key_pair = KeyPair.generate(KeyVersion.V2)
        result = key_pair.get_public_key().encapsulate()
        encapsulated_key = result.get_encapsulated_key()

        self.assertEqual(encapsulated_key.version(), KeyEncapsulationVersion.V1)
        parsed = EncapsulatedKey.from_bytes(encapsulated_key.to_bytes())
        recovered = key_pair.get_private_key().decapsulate(parsed)
        self.assertEqual(recovered.to_bytes(), result.get_secret_key().to_bytes())

    def test_mix_key_exchange(self):
        alice = KeyPair.generate(KeyVersion.V1)
        bob = KeyPair.generate(KeyVersion.V1)
        self.assertEqual(
            alice.get_private_key().mix_key_exchange(bob.get_public_key()),
            bob.get_private_key().mix_key_exchange(alice.get_public_key()),
        )

    def test_signing_objects(self):
        signer = SigningKeyPair.generate()
        self.assertEqual(signer.version(), SigningKeyVersion.V1)

        public_key = signer.get_public_key()
        self.assertEqual(public_key.version(), SigningKeyVersion.V1)
        self.assertEqual(SigningPublicKey.from_bytes(public_key.to_bytes()).version(), SigningKeyVersion.V1)

        self.assertEqual(signer.get_private_key(), signer.to_bytes())
        self.assertEqual(SigningKeyPair.from_bytes(signer.to_bytes()).version(), SigningKeyVersion.V1)

        signature = signer.sign(b"data")
        self.assertEqual(signature.version(), SignatureVersion.V1)
        self.assertTrue(signature.verify(b"data", public_key))
        self.assertFalse(signature.verify(b"other", public_key))

        parsed = Signature.from_bytes(signature.to_bytes())
        self.assertTrue(parsed.verify(b"data", public_key))
        self.assertEqual(SigningKeyPair.new_from_bytes(signer.to_bytes()).version(), SigningKeyVersion.V1)

    def test_password_hash(self):
        password_hash = PasswordHash.hash(b"password")
        self.assertEqual(password_hash.version(), PasswordHashVersion.V2)
        self.assertTrue(password_hash.verify(b"password"))
        self.assertFalse(password_hash.verify(b"wrong"))

        stored = password_hash.to_bytes()
        self.assertEqual(devolutions_crypto.get_version(stored, DataType.PASSWORD_HASH), 2)
        self.assertTrue(PasswordHash.from_bytes(stored).verify(b"password"))

        v1 = PasswordHash.hash(b"password", PasswordHashVersion.V1)
        self.assertEqual(v1.version(), PasswordHashVersion.V1)

    def test_shares(self):
        shares = devolutions_crypto.generate_shares(5, 3, 32)
        self.assertEqual(len(shares), 5)
        for share in shares:
            self.assertEqual(share.version(), SecretSharingVersion.V1)
            self.assertEqual(Share.from_bytes(share.to_bytes()).version(), SecretSharingVersion.V1)

        secret_a = devolutions_crypto.join_shares_objects([shares[0], shares[2], shares[4]])
        secret_b = devolutions_crypto.join_shares_objects([shares[1], shares[3], shares[4]])
        self.assertEqual(len(secret_a), 32)
        self.assertEqual(secret_a, secret_b)

    def test_shares_reject_invalid_input(self):
        with self.assertRaises(DevolutionsCryptoError):
            devolutions_crypto.generate_shares(3, 5, 32)
        with self.assertRaises(DevolutionsCryptoError):
            devolutions_crypto.join_shares_objects([])

    def test_derivation_and_kdf_encrypted_data(self):
        result = devolutions_crypto.derive_secret_key_pbkdf2(b"password", 10)
        parameters = DerivationParameters.from_bytes(result.parameters)
        self.assertEqual(parameters.version(), KeyDerivationVersion.V1)
        self.assertEqual(parameters.derive(b"password").to_bytes(), result.secret_key)

        blob = KdfEncryptedData.encrypt(b"data", b"password", parameters, b"aad")
        self.assertEqual(blob.version(), KdfEncryptedDataVersion.V1)
        parsed = KdfEncryptedData.from_bytes(blob.to_bytes())
        self.assertEqual(parsed.decrypt(b"password", b"aad"), b"data")
        with self.assertRaises(DevolutionsCryptoError):
            parsed.decrypt(b"wrong", b"aad")

        hashed = PasswordHash.hash_with_parameters(b"password", parameters)
        self.assertTrue(hashed.verify(b"password"))

    def test_get_version(self):
        key = devolutions_crypto.generate_key()
        stored = Ciphertext.encrypt(b"data", key, None, CiphertextVersion.V2).to_bytes()
        self.assertEqual(devolutions_crypto.get_version(stored, DataType.CIPHERTEXT), 2)

        with self.assertRaises(DevolutionsCryptoError):
            devolutions_crypto.get_version(stored, DataType.PASSWORD_HASH)
        with self.assertRaises(DevolutionsCryptoError):
            devolutions_crypto.get_version(b"", DataType.CIPHERTEXT)
        with self.assertRaises(DevolutionsCryptoError):
            devolutions_crypto.get_version(stored, DataType.NONE)

    def test_from_bytes_rejects_invalid_input(self):
        ciphertext_bytes = Ciphertext.encrypt(b"data", devolutions_crypto.generate_key()).to_bytes()
        parsers = [
            PublicKey.from_bytes,
            PrivateKey.from_bytes,
            SecretKey.from_bytes,
            SigningPublicKey.from_bytes,
            SigningKeyPair.from_bytes,
            Signature.from_bytes,
            PasswordHash.from_bytes,
            Share.from_bytes,
            EncapsulatedKey.from_bytes,
            DerivationParameters.from_bytes,
            KdfEncryptedData.from_bytes,
        ]
        for parse in parsers:
            with self.assertRaises(DevolutionsCryptoError):
                parse(b"")
            with self.assertRaises(DevolutionsCryptoError):
                parse(bytes(8))
            with self.assertRaises(DevolutionsCryptoError):
                parse(ciphertext_bytes)

        with self.assertRaises(DevolutionsCryptoError):
            Ciphertext.from_bytes(b"")
