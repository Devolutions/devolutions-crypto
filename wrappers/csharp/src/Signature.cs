namespace Devolutions.Cryptography.Signature
{
    /// <summary>
    /// A signature produced by <see cref="SigningKeyPair.Sign"/>.
    /// </summary>
    public sealed class Signature
    {
        private readonly byte[] payload;

        private Signature(byte[] payload)
        {
            this.payload = payload;
        }

        /// <summary>
        /// Deserialize a <see cref="Signature"/> from a byte array. The header is validated.
        /// </summary>
        /// <param name="data">The serialized signature.</param>
        /// <returns>Returns the deserialized <see cref="Signature"/>.</returns>
        public static Signature FromByteArray(byte[] data)
        {
            data = Utils.ValidatedCopy(data, DataType.Signature);
            return new Signature(data);
        }

        /// <summary>
        /// Serialize the <see cref="Signature"/> to a byte array.
        /// </summary>
        /// <returns>Returns a copy of the serialized signature.</returns>
        public byte[] ToByteArray()
        {
            return (byte[])this.payload.Clone();
        }

        /// <summary>
        /// Gets the version of this signature.
        /// </summary>
        /// <returns>Returns the stored <see cref="SignatureVersion"/>, never <see cref="SignatureVersion.Latest"/>.</returns>
        public SignatureVersion GetVersion()
        {
            return (SignatureVersion)Utils.GetVersion(this.payload, DataType.Signature);
        }

        /// <summary>
        /// Verify that this signature matches the data and the public key.
        /// </summary>
        /// <param name="data">The data that was signed.</param>
        /// <param name="publicKey">The signing public key.</param>
        /// <returns>Returns true if the signature is valid.</returns>
        public bool Verify(byte[] data, SigningPublicKey publicKey)
        {
            return Managed.VerifySignature(data, publicKey, this.payload);
        }
    }
}
