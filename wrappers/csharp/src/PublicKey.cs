namespace Devolutions.Cryptography
{
    /// <summary>
    /// A public key. It can be shared on unsecured channels.
    /// </summary>
    public sealed class PublicKey
    {
        private const ushort PublicSubtype = 2;

        private readonly byte[] payload;

        private PublicKey(byte[] payload)
        {
            this.payload = payload;
        }

        /// <summary>
        /// Deserialize a <see cref="PublicKey"/> from a byte array. The header is validated.
        /// </summary>
        /// <param name="data">The serialized public key.</param>
        /// <returns>Returns the deserialized <see cref="PublicKey"/>.</returns>
        public static PublicKey FromByteArray(byte[] data)
        {
            data = Utils.ValidatedCopy(data, DataType.Key);

            if (data.Length < Utils.HeaderSize || (data[4] | (data[5] << 8)) != PublicSubtype)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            return new PublicKey(data);
        }

        /// <summary>
        /// Serialize the <see cref="PublicKey"/> to a byte array.
        /// </summary>
        /// <returns>Returns a copy of the serialized public key.</returns>
        public byte[] ToByteArray()
        {
            return (byte[])this.payload.Clone();
        }

        /// <summary>
        /// Gets the version of this key.
        /// </summary>
        /// <returns>Returns the stored <see cref="KeyVersion"/>, never <see cref="KeyVersion.Latest"/>.</returns>
        public KeyVersion GetVersion()
        {
            return (KeyVersion)Utils.GetVersion(this.payload, DataType.Key);
        }

        /// <summary>
        /// Encapsulate a fresh secret to this public key.
        /// </summary>
        /// <param name="version">The key encapsulation version to use.</param>
        /// <returns>Returns the encapsulated key and the secret key it protects.</returns>
        public EncapsulationResult Encapsulate(KeyEncapsulationVersion version = KeyEncapsulationVersion.Latest)
        {
            return Managed.Encapsulate(this.payload, version);
        }
    }
}
