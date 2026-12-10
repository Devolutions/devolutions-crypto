import unittest
import devolutions_crypto
from base64 import b64encode, b64decode

class TestAsymmetric(unittest.TestCase):
    def test_asymmetric(self):
        keypair = devolutions_crypto.generate_keypair()
        plaintext = b'Test plaintext'

        ciphertext = devolutions_crypto.encrypt_asymmetric(plaintext, keypair.get_public_key().to_bytes())

        self.assertEqual(devolutions_crypto.decrypt_asymmetric(ciphertext, keypair.get_private_key().to_bytes()), plaintext)

    def test_asymmetric_with_aad(self):
        keypair = devolutions_crypto.generate_keypair()
        plaintext = b'Test plaintext'
        aad = b"Test AAD"

        ciphertext = devolutions_crypto.encrypt_asymmetric_with_aad(plaintext, keypair.get_public_key().to_bytes(), aad)

        self.assertEqual(devolutions_crypto.decrypt_asymmetric_with_aad(ciphertext, keypair.get_private_key().to_bytes(), aad), plaintext)

        with self.assertRaises(devolutions_crypto.DevolutionsCryptoError):
            devolutions_crypto.decrypt_asymmetric(ciphertext, keypair.get_private_key().to_bytes())

        with self.assertRaises(devolutions_crypto.DevolutionsCryptoError):
            devolutions_crypto.decrypt_asymmetric_with_aad(ciphertext, keypair.get_private_key().to_bytes(), b"Wrong AAD")


if __name__ == "__main__":
    unittest.main()
