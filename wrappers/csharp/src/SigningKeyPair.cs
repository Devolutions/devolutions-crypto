namespace Devolutions.Cryptography.Signature
{
    using System;

    /// <summary>
    /// Class used to represent a signing key pair from Devolutions Crypto.
    /// </summary>
    public class SigningKeyPair
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="SigningKeyPair"/> class.
        /// </summary>
        public SigningKeyPair(byte[] payload)
        {
            this.Payload = payload;
        }

        /// <summary>
        /// Gets or sets the raw key pair data.
        /// </summary>
        internal byte[] Payload { get; set; }

        /// <summary>
        /// Deserialize the SigningKeyPair class from a little endian byte array.
        /// </summary>
        /// <param name="data">The data to deserialize.</param>
        /// <returns>Returns the deserialized parameters.</returns>
        public static SigningKeyPair FromByteArray(byte[] data)
        {
            SigningKeyPair keypair = new SigningKeyPair(data);
            return keypair;
        }

        /// <summary>
        /// Extract the public key from the key pair.
        /// </summary>
        /// <returns>Returns the extracted public key.</returns>
        public SigningPublicKey GetPublicKey()
        {
            byte[] publicKeyNative = new byte[Native.GetSigningPublicKeySize(this.Payload, (UIntPtr)this.Payload.Length)];

            long res = Native.GetSigningPublicKey(this.Payload, (UIntPtr)this.Payload.Length, publicKeyNative, (UIntPtr)publicKeyNative.Length);

            if (res < 0)
            {
                Utils.HandleError(res);
            }

            return SigningPublicKey.FromByteArray(publicKeyNative);
        }

        /// <summary>
        /// Serialize the SigningKeyPair class to a little endian byte array.
        /// </summary>
        /// <returns>Returns SigningKeyPair class to a little endian byte array.</returns>
        public byte[] ToByteArray()
        {
            return this.Payload;
        }

        /// <summary>
        /// Generate a new <see cref="SigningKeyPair"/>.
        /// </summary>
        /// <param name="version">The signing key version to use.</param>
        /// <returns>Returns the generated <see cref="SigningKeyPair"/>.</returns>
        public static SigningKeyPair Generate(SigningKeyVersion version = SigningKeyVersion.Latest)
        {
            return Managed.GenerateSigningKeyPair(ToSignatureVersion(version));
        }

        /// <summary>
        /// Sign data with this key pair.
        /// </summary>
        /// <param name="data">The data to sign.</param>
        /// <param name="version">The signature version to use.</param>
        /// <returns>Returns the <see cref="Signature"/>.</returns>
        public Signature Sign(byte[] data, SignatureVersion version = SignatureVersion.Latest)
        {
            byte[] signature = Managed.Sign(data, this, version) ?? throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            return Signature.FromByteArray(signature);
        }

        /// <summary>
        /// Gets the version of this signing key pair.
        /// </summary>
        /// <returns>Returns the stored <see cref="SigningKeyVersion"/>, never <see cref="SigningKeyVersion.Latest"/>.</returns>
        public SigningKeyVersion GetVersion()
        {
            return (SigningKeyVersion)Utils.GetVersion(this.Payload, DataType.SigningKey);
        }

        private static SignatureVersion ToSignatureVersion(SigningKeyVersion version)
        {
            return version switch
            {
                SigningKeyVersion.Latest => SignatureVersion.Latest,
                SigningKeyVersion.V1 => SignatureVersion.V1,
                _ => throw new DevolutionsCryptoException(ManagedError.InvalidParameter),
            };
        }
    }
}
