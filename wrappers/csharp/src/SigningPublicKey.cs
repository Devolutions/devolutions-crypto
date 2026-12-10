namespace Devolutions.Cryptography.Signature
{
    /// <summary>
    /// Class used to represent a signing public key from Devolutions Crypto.
    /// </summary>
    public class SigningPublicKey
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="SigningPublicKey"/> class.
        /// </summary>
        public SigningPublicKey(byte[] payload)
        {
            this.Payload = payload;
        }

        /// <summary>
        /// Gets or sets the raw public key data.
        /// </summary>
        internal byte[] Payload { get; set; }

        /// <summary>
        /// Deserialize the SigningPublicKey class from a little endian byte array.
        /// </summary>
        /// <param name="data">The data to deserialize.</param>
        /// <returns>Returns the deserialized parameters.</returns>
        public static SigningPublicKey FromByteArray(byte[] data)
        {
            SigningPublicKey publicKey = new(data);
            return publicKey;
        }

        /// <summary>
        /// Serialize the SigningPublicKey class to a little endian byte array.
        /// </summary>
        /// <returns>Returns SigningPublicKey class to a little endian byte array.</returns>
        public byte[] ToByteArray()
        {
            return this.Payload;
        }

        /// <summary>
        /// Gets the version of this signing public key.
        /// </summary>
        /// <returns>Returns the stored <see cref="SigningKeyVersion"/>, never <see cref="SigningKeyVersion.Latest"/>.</returns>
        public SigningKeyVersion GetVersion()
        {
            return (SigningKeyVersion)Utils.GetVersion(this.Payload, DataType.SigningKey);
        }
    }
}