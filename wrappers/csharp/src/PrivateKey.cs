namespace Devolutions.Cryptography
{
    /// <summary>
    /// A private key. It must never be sent over an insecure channel or stored unsecurely.
    /// </summary>
    public sealed class PrivateKey
    {
        private const ushort PrivateSubtype = 1;

        private readonly byte[] payload;

        private PrivateKey(byte[] payload)
        {
            this.payload = payload;
        }

        /// <summary>
        /// Deserialize a <see cref="PrivateKey"/> from a byte array. The header is validated.
        /// </summary>
        /// <param name="data">The serialized private key.</param>
        /// <returns>Returns the deserialized <see cref="PrivateKey"/>.</returns>
        public static PrivateKey FromByteArray(byte[] data)
        {
            data = Utils.ValidatedCopy(data, DataType.Key);

            if (data.Length < Utils.HeaderSize || (data[4] | (data[5] << 8)) != PrivateSubtype)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            return new PrivateKey(data);
        }

        internal byte[] Payload => this.payload;

        /// <summary>
        /// Serialize the <see cref="PrivateKey"/> to a byte array.
        /// </summary>
        /// <returns>Returns a copy of the serialized private key.</returns>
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
        /// Perform a key exchange between this private key and another party's public key.
        /// </summary>
        /// <param name="publicKey">The other party's public key.</param>
        /// <returns>Returns the shared secret.</returns>
        public byte[] MixKeyExchange(PublicKey publicKey)
        {
            if (publicKey == null)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            return Managed.MixKeyExchange(this.payload, publicKey.ToByteArray());
        }

        /// <summary>
        /// Recover the secret key protected by an <see cref="EncapsulatedKey"/>.
        /// </summary>
        /// <param name="encapsulatedKey">The encapsulated key produced for the matching public key.</param>
        /// <returns>Returns the recovered <see cref="SecretKey"/>.</returns>
        public SecretKey Decapsulate(EncapsulatedKey encapsulatedKey)
        {
            if (encapsulatedKey == null)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            return Managed.Decapsulate(this.payload, encapsulatedKey.ToByteArray());
        }
    }
}
