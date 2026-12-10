namespace Devolutions.Cryptography
{
    /// <summary>
    /// A key encapsulation produced by <see cref="PublicKey.Encapsulate"/>.
    /// </summary>
    public sealed class EncapsulatedKey
    {
        private readonly byte[] payload;

        private EncapsulatedKey(byte[] payload)
        {
            this.payload = payload;
        }

        /// <summary>
        /// Deserialize an <see cref="EncapsulatedKey"/> from a byte array. The header is validated.
        /// </summary>
        /// <param name="data">The serialized encapsulated key.</param>
        /// <returns>Returns the deserialized <see cref="EncapsulatedKey"/>.</returns>
        public static EncapsulatedKey FromByteArray(byte[] data)
        {
            data = Utils.ValidatedCopy(data, DataType.EncapsulatedKey);
            return new EncapsulatedKey(data);
        }

        /// <summary>
        /// Serialize the <see cref="EncapsulatedKey"/> to a byte array.
        /// </summary>
        /// <returns>Returns a copy of the serialized encapsulated key.</returns>
        public byte[] ToByteArray()
        {
            return (byte[])this.payload.Clone();
        }

        /// <summary>
        /// Gets the version of this encapsulated key.
        /// </summary>
        /// <returns>Returns the stored <see cref="KeyEncapsulationVersion"/>, never <see cref="KeyEncapsulationVersion.Latest"/>.</returns>
        public KeyEncapsulationVersion GetVersion()
        {
            return (KeyEncapsulationVersion)Utils.GetVersion(this.payload, DataType.EncapsulatedKey);
        }
    }
}
