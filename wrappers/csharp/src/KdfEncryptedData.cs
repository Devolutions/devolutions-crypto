namespace Devolutions.Cryptography
{
    /// <summary>
    /// A blob holding key derivation parameters and a ciphertext encrypted with a password.
    /// </summary>
    public sealed class KdfEncryptedData
    {
        private readonly byte[] payload;

        private KdfEncryptedData(byte[] payload)
        {
            this.payload = payload;
        }

        /// <summary>
        /// Deserialize a <see cref="KdfEncryptedData"/> from a byte array. The header is validated.
        /// </summary>
        /// <param name="data">The serialized blob.</param>
        /// <returns>Returns the deserialized <see cref="KdfEncryptedData"/>.</returns>
        public static KdfEncryptedData FromByteArray(byte[] data)
        {
            data = Utils.ValidatedCopy(data, DataType.KdfEncryptedData);
            return new KdfEncryptedData(data);
        }

        /// <summary>
        /// Encrypt data with a password.
        /// </summary>
        /// <param name="data">The data to encrypt.</param>
        /// <param name="password">The password.</param>
        /// <param name="parameters">The derivation parameters to use, or null for the defaults.</param>
        /// <param name="aad">Optional additional authenticated data.</param>
        /// <param name="version">The ciphertext version to use.</param>
        /// <returns>Returns the encrypted <see cref="KdfEncryptedData"/>.</returns>
        public static KdfEncryptedData Encrypt(byte[] data, byte[] password, DerivationParameters? parameters = null, byte[]? aad = null, CipherTextVersion version = CipherTextVersion.Latest)
        {
            return new KdfEncryptedData(Managed.DeriveEncryptWithPassword(data, password, aad, parameters, version));
        }

        /// <summary>
        /// Serialize the <see cref="KdfEncryptedData"/> to a byte array.
        /// </summary>
        /// <returns>Returns a copy of the serialized blob.</returns>
        public byte[] ToByteArray()
        {
            return (byte[])this.payload.Clone();
        }

        /// <summary>
        /// Gets the version of this blob.
        /// </summary>
        /// <returns>Returns the stored <see cref="KdfEncryptedDataVersion"/>, never <see cref="KdfEncryptedDataVersion.Latest"/>.</returns>
        public KdfEncryptedDataVersion GetVersion()
        {
            return (KdfEncryptedDataVersion)Utils.GetVersion(this.payload, DataType.KdfEncryptedData);
        }

        /// <summary>
        /// Decrypt with a password.
        /// </summary>
        /// <param name="password">The password.</param>
        /// <param name="aad">Optional additional authenticated data used during encryption.</param>
        /// <returns>Returns the decrypted data.</returns>
        public byte[] Decrypt(byte[] password, byte[]? aad = null)
        {
            return Managed.DeriveDecryptWithPassword(this.payload, password, aad) ?? throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
        }
    }
}
