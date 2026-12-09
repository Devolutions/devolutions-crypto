#pragma warning disable SA1600 // Elements should be documented

namespace Devolutions.Crypto.Tests
{
    using System;
    using System.IO;

    using Devolutions.Cryptography;
    using Devolutions.Cryptography.Signature;

    using Microsoft.VisualStudio.TestTools.UnitTesting;

    [TestClass]
    public class TestObjects
    {
        private static readonly byte[] Data = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };

        [TestMethod]
        public void GetVersionReadsTheStoredVersion()
        {
            byte[] v1 = Managed.EncryptWithKey(Data, TestData.BytesTestKey, null, CipherTextVersion.V1)!;
            byte[] v2 = Managed.EncryptWithKey(Data, TestData.BytesTestKey, null, CipherTextVersion.V2)!;

            Assert.AreEqual(1, Utils.GetVersion(v1, DataType.Cipher));
            Assert.AreEqual(2, Utils.GetVersion(v2, DataType.Cipher));
            Assert.AreEqual(2, Utils.GetVersionFromBase64(Convert.ToBase64String(v2), DataType.Cipher));

            byte[] prefixed = new byte[3 + v1.Length];
            Array.Copy(v1, 0, prefixed, 3, v1.Length);
            using MemoryStream stream = new MemoryStream(prefixed);
            stream.Position = 3;
            Assert.AreEqual(1, Utils.GetVersionFromStream(stream, DataType.Cipher));
            Assert.AreEqual(3, stream.Position);
        }

        [TestMethod]
        public void GetVersionRejectsInvalidInput()
        {
            byte[] cipher = Managed.EncryptWithKey(Data, TestData.BytesTestKey)!;

            Assert.ThrowsException<DevolutionsCryptoException>(() => Utils.GetVersion(null, DataType.Cipher));
            Assert.ThrowsException<DevolutionsCryptoException>(() => Utils.GetVersion(cipher, DataType.PasswordHash));
            Assert.ThrowsException<DevolutionsCryptoException>(() => Utils.GetVersion(new byte[4], DataType.Cipher));
            Assert.ThrowsException<DevolutionsCryptoException>(() => Utils.GetVersion(new byte[8], DataType.Cipher));
            Assert.ThrowsException<DevolutionsCryptoException>(() => Utils.GetVersionFromStream(new MemoryStream(new byte[4]), DataType.Cipher));
        }

        [TestMethod]
        public void CiphertextRoundTrip()
        {
            SecretKey secretKey = SecretKey.Generate();

            foreach (CipherTextVersion version in new[] { CipherTextVersion.V1, CipherTextVersion.V2 })
            {
                Ciphertext cipher = Ciphertext.Encrypt(Data, TestData.BytesTestKey, null, version);
                Assert.AreEqual(version, cipher.GetVersion());
                CollectionAssert.AreEqual(Data, cipher.Decrypt(TestData.BytesTestKey));

                Ciphertext parsed = Ciphertext.FromByteArray(cipher.ToByteArray());
                Assert.AreEqual(version, parsed.GetVersion());
                CollectionAssert.AreEqual(Data, parsed.Decrypt(TestData.BytesTestKey));
            }

            Ciphertext latest = Ciphertext.Encrypt(Data, secretKey);
            Assert.AreNotEqual(CipherTextVersion.Latest, latest.GetVersion());
            CollectionAssert.AreEqual(Data, latest.Decrypt(secretKey));

            byte[] aad = new byte[] { 9, 9 };
            Ciphertext withAad = Ciphertext.Encrypt(Data, TestData.BytesTestKey, aad);
            CollectionAssert.AreEqual(Data, withAad.Decrypt(TestData.BytesTestKey, aad));
            Assert.ThrowsException<DevolutionsCryptoException>(() => withAad.Decrypt(TestData.BytesTestKey));
        }

        [TestMethod]
        public void CiphertextRejectsOtherTypes()
        {
            byte[] hash = Managed.HashPassword(Data);
            Assert.ThrowsException<DevolutionsCryptoException>(() => Ciphertext.FromByteArray(hash));
            Assert.ThrowsException<DevolutionsCryptoException>(() => Ciphertext.FromByteArray(new byte[3]));
        }

        [TestMethod]
        public void KeyPairObjects()
        {
            foreach (KeyVersion version in new[] { KeyVersion.V1, KeyVersion.V2 })
            {
                KeyPair pair = KeyPair.Generate(version);
                Assert.AreEqual(version, pair.GetVersion());

                PublicKey publicKey = pair.GetPublicKey();
                PrivateKey privateKey = pair.GetPrivateKey();
                Assert.AreEqual(version, publicKey.GetVersion());
                Assert.AreEqual(version, privateKey.GetVersion());
                CollectionAssert.AreEqual(pair.PublicKey, publicKey.ToByteArray());
                CollectionAssert.AreEqual(pair.PrivateKey, privateKey.ToByteArray());

                Assert.AreEqual(version, PublicKey.FromByteArray(pair.PublicKey!).GetVersion());
                Assert.AreEqual(version, PrivateKey.FromByteArray(pair.PrivateKey!).GetVersion());
            }

            KeyPair latest = KeyPair.Generate();
            Assert.AreNotEqual(KeyVersion.Latest, latest.GetVersion());
        }

        [TestMethod]
        public void KeyObjectsRejectTheWrongSubtype()
        {
            KeyPair pair = KeyPair.Generate(KeyVersion.V1);
            SecretKey secret = SecretKey.Generate();

            Assert.ThrowsException<DevolutionsCryptoException>(() => PublicKey.FromByteArray(pair.PrivateKey!));
            Assert.ThrowsException<DevolutionsCryptoException>(() => PrivateKey.FromByteArray(pair.PublicKey!));
            Assert.ThrowsException<DevolutionsCryptoException>(() => PublicKey.FromByteArray(secret.ToByteArray()));
        }

        [TestMethod]
        public void KeyPairWithMissingKeysThrows()
        {
            KeyPair pair = new KeyPair();
            Assert.ThrowsException<DevolutionsCryptoException>(() => pair.GetPublicKey());
            Assert.ThrowsException<DevolutionsCryptoException>(() => pair.GetPrivateKey());
        }

        [TestMethod]
        public void KeyPairSettersStillWork()
        {
            KeyPair source = KeyPair.Generate(KeyVersion.V1);
            KeyPair copy = new KeyPair { PublicKey = source.PublicKey, PrivateKey = source.PrivateKey };
            Assert.AreEqual(KeyVersion.V1, copy.GetVersion());
        }

        [TestMethod]
        public void AsymmetricEncryptionWithObjects()
        {
            foreach ((KeyVersion keyVersion, CipherTextVersion cipherVersion) in new[] { (KeyVersion.V1, CipherTextVersion.V2), (KeyVersion.V2, CipherTextVersion.V3) })
            {
                KeyPair pair = KeyPair.Generate(keyVersion);
                Ciphertext cipher = Ciphertext.EncryptAsymmetric(Data, pair.GetPublicKey(), null, cipherVersion);
                Assert.AreEqual(cipherVersion, cipher.GetVersion());
                CollectionAssert.AreEqual(Data, cipher.DecryptAsymmetric(pair.GetPrivateKey()));
            }
        }

        [TestMethod]
        public void KeyExchangeWithObjects()
        {
            KeyPair alice = KeyPair.Generate(KeyVersion.V1);
            KeyPair bob = KeyPair.Generate(KeyVersion.V1);

            byte[] aliceSecret = alice.GetPrivateKey().MixKeyExchange(bob.GetPublicKey());
            byte[] bobSecret = bob.GetPrivateKey().MixKeyExchange(alice.GetPublicKey());
            CollectionAssert.AreEqual(aliceSecret, bobSecret);
        }

        [TestMethod]
        public void EncapsulationWithObjects()
        {
            KeyPair pair = KeyPair.Generate(KeyVersion.V2);
            EncapsulationResult result = pair.GetPublicKey().Encapsulate();

            EncapsulatedKey encapsulated = result.GetEncapsulatedKey();
            Assert.AreEqual(KeyEncapsulationVersion.V1, encapsulated.GetVersion());
            Assert.AreEqual(KeyEncapsulationVersion.V1, EncapsulatedKey.FromByteArray(encapsulated.ToByteArray()).GetVersion());

            SecretKey recovered = pair.GetPrivateKey().Decapsulate(encapsulated);
            CollectionAssert.AreEqual(result.SecretKey.ToByteArray(), recovered.ToByteArray());
        }

        [TestMethod]
        public void SecretKeyVersion()
        {
            SecretKey key = SecretKey.Generate(KeyVersion.V1);
            Assert.AreEqual(KeyVersion.V1, key.GetVersion());
            Assert.AreEqual(KeyVersion.V1, SecretKey.FromByteArray(key.ToByteArray()).GetVersion());
            Assert.ThrowsException<DevolutionsCryptoException>(() => SecretKey.Generate(KeyVersion.V2));
        }

        [TestMethod]
        public void SigningWithObjects()
        {
            SigningKeyPair pair = SigningKeyPair.Generate(SigningKeyVersion.V1);
            Assert.AreEqual(SigningKeyVersion.V1, pair.GetVersion());

            SigningPublicKey publicKey = pair.GetPublicKey();
            Assert.AreEqual(SigningKeyVersion.V1, publicKey.GetVersion());

            Cryptography.Signature.Signature signature = pair.Sign(Data, SignatureVersion.V1);
            Assert.AreEqual(SignatureVersion.V1, signature.GetVersion());
            Assert.IsTrue(signature.Verify(Data, publicKey));
            Assert.IsFalse(signature.Verify(new byte[] { 0 }, publicKey));

            Cryptography.Signature.Signature parsed = Cryptography.Signature.Signature.FromByteArray(signature.ToByteArray());
            Assert.AreEqual(SignatureVersion.V1, parsed.GetVersion());
            Assert.IsTrue(parsed.Verify(Data, publicKey));
        }

        [TestMethod]
        public void PasswordHashWithObjects()
        {
            byte[] password = new byte[] { 1, 2, 3 };

            foreach (PasswordHashVersion version in new[] { PasswordHashVersion.V1, PasswordHashVersion.V2 })
            {
                PasswordHash hash = PasswordHash.Hash(password, version);
                Assert.AreEqual(version, hash.GetVersion());
                Assert.IsTrue(hash.Verify(password));
                Assert.IsFalse(hash.Verify(new byte[] { 9 }));
                Assert.AreEqual(version, PasswordHash.FromByteArray(hash.ToByteArray()).GetVersion());
            }

            KeyDerivationResult derived = Managed.DeriveSecretKeyPbkdf2(password);
            PasswordHash withParameters = PasswordHash.Hash(password, derived.Parameters);
            Assert.AreEqual(PasswordHashVersion.V2, withParameters.GetVersion());
            Assert.IsTrue(withParameters.Verify(password));
        }

        [TestMethod]
        public void SharesWithObjects()
        {
            Share[] shares = Share.Generate(5, 3, 32);
            Assert.AreEqual(5, shares.Length);

            foreach (Share share in shares)
            {
                Assert.AreEqual(SecretSharingVersion.V1, share.GetVersion());
                Assert.AreEqual(SecretSharingVersion.V1, Share.FromByteArray(share.ToByteArray()).GetVersion());
            }

            byte[] secret = Share.Join(new[] { shares[0], shares[2], shares[4] });
            Assert.AreEqual(32, secret.Length);
            CollectionAssert.AreEqual(secret, Share.Join(new[] { shares[1], shares[3], shares[4] }));
        }

        [TestMethod]
        public void KdfEncryptedDataWithObjects()
        {
            byte[] password = new byte[] { 4, 5, 6 };
            DerivationParameters parameters = DerivationParameters.FromByteArray(Managed.GetPbkdf2DerivationParameters(10));

            Assert.AreEqual(KeyDerivationVersion.V1, parameters.GetVersion());

            KdfEncryptedData blob = KdfEncryptedData.Encrypt(Data, password, parameters);
            Assert.AreEqual(KdfEncryptedDataVersion.V1, blob.GetVersion());
            CollectionAssert.AreEqual(Data, blob.Decrypt(password));

            KdfEncryptedData parsed = KdfEncryptedData.FromByteArray(blob.ToByteArray());
            Assert.AreEqual(KdfEncryptedDataVersion.V1, parsed.GetVersion());
            CollectionAssert.AreEqual(Data, parsed.Decrypt(password));
        }

        [TestMethod]
        public void DerivationParametersVersions()
        {
            DerivationParameters pbkdf2 = DerivationParameters.FromByteArray(Managed.GetPbkdf2DerivationParameters(10));
            DerivationParameters argon2 = DerivationParameters.FromByteArray(Managed.GetArgon2DerivationParameters());

            Assert.AreEqual(KeyDerivationVersion.V1, pbkdf2.GetVersion());
            Assert.AreEqual(KeyDerivationVersion.V2, argon2.GetVersion());
        }

        [TestMethod]
        public void OnlineCiphertextHeaderVersion()
        {
            using MemoryStream output = new MemoryStream();
            using EncryptionStream stream = new EncryptionStream(TestData.BytesTestKey, [], 1000, false, 0, output);

            OnlineCiphertextHeader header = OnlineCiphertextHeader.FromByteArray(stream.GetHeader());
            Assert.AreEqual(OnlineCiphertextVersion.V1, header.GetVersion());
            Assert.AreEqual(OnlineCiphertextVersion.V1, OnlineCiphertextHeader.FromByteArray(header.ToByteArray()).GetVersion());
        }

        [TestMethod]
        public void ToByteArrayReturnsACopy()
        {
            Ciphertext cipher = Ciphertext.Encrypt(Data, TestData.BytesTestKey);
            byte[] first = cipher.ToByteArray();
            first[0] ^= 0xFF;
            Assert.AreNotEqual(first[0], cipher.ToByteArray()[0]);
        }

        [TestMethod]
        public void FromByteArrayCopiesTheInput()
        {
            byte[] bytes = Managed.EncryptWithKey(Data, TestData.BytesTestKey, null, CipherTextVersion.V2)!;
            byte[] original = (byte[])bytes.Clone();

            Ciphertext cipher = Ciphertext.FromByteArray(bytes);
            bytes[0] ^= 0xFF;
            bytes[6] = 0;

            CollectionAssert.AreEqual(original, cipher.ToByteArray());
            Assert.AreEqual(CipherTextVersion.V2, cipher.GetVersion());
        }

        [TestMethod]
        public void GetVersionFromStreamHandlesShortReads()
        {
            byte[] bytes = Managed.EncryptWithKey(Data, TestData.BytesTestKey, null, CipherTextVersion.V2)!;
            using ChunkedStream stream = new ChunkedStream(bytes);

            Assert.AreEqual(2, Utils.GetVersionFromStream(stream, DataType.Cipher));
            Assert.AreEqual(0, stream.Position);
        }

        private sealed class ChunkedStream : MemoryStream
        {
            public ChunkedStream(byte[] buffer)
                : base(buffer)
            {
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                return base.Read(buffer, offset, Math.Min(count, 3));
            }
        }

        [TestMethod]
        public void GetVersionRejectsAnUnknownVersion()
        {
            byte[] cipher = Managed.EncryptWithKey(Data, TestData.BytesTestKey)!;
            cipher[6] = 99;
            cipher[7] = 0;

            Assert.ThrowsException<DevolutionsCryptoException>(() => Utils.GetVersion(cipher, DataType.Cipher));
            Assert.ThrowsException<DevolutionsCryptoException>(() => Ciphertext.FromByteArray(cipher));
        }

        [TestMethod]
        public void GetVersionRejectsAnUndefinedDataType()
        {
            byte[] cipher = Managed.EncryptWithKey(Data, TestData.BytesTestKey)!;

            Assert.ThrowsException<DevolutionsCryptoException>(() => Utils.GetVersion(cipher, (DataType)200));
        }

        [TestMethod]
        public void ShareJoinRejectsAShareShorterThanItsHeaderAndPayload()
        {
            Share[] shares = Share.Generate(3, 2, 10);
            byte[] truncated = new byte[8];
            Array.Copy(shares[0].ToByteArray(), truncated, truncated.Length);

            Assert.ThrowsException<DevolutionsCryptoException>(() => Share.Join(new[] { Share.FromByteArray(truncated), shares[1] }));
        }
    }
}
