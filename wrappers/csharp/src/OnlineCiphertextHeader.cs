namespace Devolutions.Cryptography
{
    /// <summary>
    /// The header of an online (chunked) ciphertext.
    /// </summary>
    public sealed class OnlineCiphertextHeader
    {
        private readonly byte[] payload;

        private OnlineCiphertextHeader(byte[] payload)
        {
            this.payload = payload;
        }

        /// <summary>
        /// Deserialize an <see cref="OnlineCiphertextHeader"/> from a byte array. The header is validated.
        /// </summary>
        /// <param name="data">The serialized online ciphertext header.</param>
        /// <returns>Returns the deserialized <see cref="OnlineCiphertextHeader"/>.</returns>
        public static OnlineCiphertextHeader FromByteArray(byte[] data)
        {
            data = Utils.ValidatedCopy(data, DataType.OnlineCiphertext);
            return new OnlineCiphertextHeader(data);
        }

        /// <summary>
        /// Serialize the <see cref="OnlineCiphertextHeader"/> to a byte array.
        /// </summary>
        /// <returns>Returns a copy of the serialized header.</returns>
        public byte[] ToByteArray()
        {
            return (byte[])this.payload.Clone();
        }

        /// <summary>
        /// Gets the version of this online ciphertext.
        /// </summary>
        /// <returns>Returns the stored <see cref="OnlineCiphertextVersion"/>, never <see cref="OnlineCiphertextVersion.Latest"/>.</returns>
        public OnlineCiphertextVersion GetVersion()
        {
            return (OnlineCiphertextVersion)Utils.GetVersion(this.payload, DataType.OnlineCiphertext);
        }
    }
}
