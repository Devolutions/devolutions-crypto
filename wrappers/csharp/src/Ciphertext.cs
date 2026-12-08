namespace Devolutions.Cryptography
{
    /// <summary>
    /// A ciphertext produced by Devolutions Crypto. It can be symmetric or asymmetric.
    /// </summary>
    public sealed class Ciphertext
    {
        private readonly byte[] payload;

        private Ciphertext(byte[] payload)
        {
            this.payload = payload;
        }

        /// <summary>
        /// Deserialize a <see cref="Ciphertext"/> from a byte array. The header is validated.
        /// </summary>
        /// <param name="data">The serialized ciphertext.</param>
        /// <returns>Returns the deserialized <see cref="Ciphertext"/>.</returns>
        public static Ciphertext FromByteArray(byte[] data)
        {
            data = Utils.ValidatedCopy(data, DataType.Cipher);
            return new Ciphertext(data);
        }

        /// <summary>
        /// Encrypt data with a symmetric key.
        /// </summary>
        /// <param name="data">The data to encrypt.</param>
        /// <param name="key">The key to encrypt with.</param>
        /// <param name="aad">Optional additional authenticated data.</param>
        /// <param name="version">The ciphertext version to use.</param>
        /// <returns>Returns the encrypted <see cref="Ciphertext"/>.</returns>
        public static Ciphertext Encrypt(byte[] data, byte[] key, byte[]? aad = null, CipherTextVersion version = CipherTextVersion.Latest)
        {
            return new Ciphertext(Managed.Encrypt(data, key, aad, version) ?? throw new DevolutionsCryptoException(ManagedError.InvalidParameter));
        }

        /// <summary>
        /// Encrypt data with a <see cref="SecretKey"/>.
        /// </summary>
        /// <param name="data">The data to encrypt.</param>
        /// <param name="key">The key to encrypt with.</param>
        /// <param name="aad">Optional additional authenticated data.</param>
        /// <param name="version">The ciphertext version to use.</param>
        /// <returns>Returns the encrypted <see cref="Ciphertext"/>.</returns>
        public static Ciphertext Encrypt(byte[] data, SecretKey key, byte[]? aad = null, CipherTextVersion version = CipherTextVersion.Latest)
        {
            return new Ciphertext(Managed.Encrypt(data, key, aad, version) ?? throw new DevolutionsCryptoException(ManagedError.InvalidParameter));
        }

        /// <summary>
        /// Encrypt data with a <see cref="PublicKey"/>.
        /// </summary>
        /// <param name="data">The data to encrypt.</param>
        /// <param name="key">The public key to encrypt with.</param>
        /// <param name="aad">Optional additional authenticated data.</param>
        /// <param name="version">The ciphertext version to use.</param>
        /// <returns>Returns the encrypted <see cref="Ciphertext"/>.</returns>
        public static Ciphertext EncryptAsymmetric(byte[] data, PublicKey key, byte[]? aad = null, CipherTextVersion version = CipherTextVersion.Latest)
        {
            if (key == null)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            return new Ciphertext(Managed.EncryptAsymmetric(data, key.ToByteArray(), aad, version) ?? throw new DevolutionsCryptoException(ManagedError.InvalidParameter));
        }

        /// <summary>
        /// Serialize the <see cref="Ciphertext"/> to a byte array.
        /// </summary>
        /// <returns>Returns a copy of the serialized ciphertext.</returns>
        public byte[] ToByteArray()
        {
            return (byte[])this.payload.Clone();
        }

        /// <summary>
        /// Gets the version of this ciphertext.
        /// </summary>
        /// <returns>Returns the stored <see cref="CipherTextVersion"/>, never <see cref="CipherTextVersion.Latest"/>.</returns>
        public CipherTextVersion GetVersion()
        {
            return (CipherTextVersion)Utils.GetVersion(this.payload, DataType.Cipher);
        }

        /// <summary>
        /// Decrypt with a symmetric key.
        /// </summary>
        /// <param name="key">The key to decrypt with.</param>
        /// <param name="aad">Optional additional authenticated data used during encryption.</param>
        /// <returns>Returns the decrypted data.</returns>
        public byte[] Decrypt(byte[] key, byte[]? aad = null)
        {
            return Managed.Decrypt(this.payload, key, aad) ?? throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
        }

        /// <summary>
        /// Decrypt with a <see cref="SecretKey"/>.
        /// </summary>
        /// <param name="key">The key to decrypt with.</param>
        /// <param name="aad">Optional additional authenticated data used during encryption.</param>
        /// <returns>Returns the decrypted data.</returns>
        public byte[] Decrypt(SecretKey key, byte[]? aad = null)
        {
            return Managed.Decrypt(this.payload, key, aad) ?? throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
        }

        /// <summary>
        /// Decrypt with a <see cref="PrivateKey"/>.
        /// </summary>
        /// <param name="key">The private key to decrypt with.</param>
        /// <param name="aad">Optional additional authenticated data used during encryption.</param>
        /// <returns>Returns the decrypted data.</returns>
        public byte[] DecryptAsymmetric(PrivateKey key, byte[]? aad = null)
        {
            if (key == null)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            return Managed.DecryptAsymmetric(this.payload, key.ToByteArray(), aad) ?? throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
        }
    }
}
