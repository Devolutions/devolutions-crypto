namespace Devolutions.Cryptography
{
    using System;

    /// <summary>
    /// Utilitary class to contain both the private and public key.
    /// </summary>
    public class KeyPair
    {
        /// <summary>
        /// Gets or sets the private key.
        /// </summary>
        public byte[]? PrivateKey { get; set; }

        /// <summary>
        /// Gets the private key as base 64 string.
        /// </summary>
        public string? PrivateKeyString
        {
            get
            {
                if (this.PrivateKey == null)
                {
                    return null;
                }

                return Convert.ToBase64String(this.PrivateKey);
            }
        }

        /// <summary>
        /// Gets or sets the public key.
        /// </summary>
        public byte[]? PublicKey { get; set; }

        /// <summary>
        /// Gets the public key key as base 64 string.
        /// </summary>
        public string? PublicKeyString
        {
            get
            {
                if (this.PublicKey == null)
                {
                    return null;
                }

                return Convert.ToBase64String(this.PublicKey);
            }
        }

        /// <summary>
        /// Generate a new key pair.
        /// </summary>
        /// <param name="version">The key version to use.</param>
        /// <returns>Returns the generated <see cref="KeyPair"/>.</returns>
        public static KeyPair Generate(KeyVersion version = KeyVersion.Latest)
        {
            return Managed.GenerateKeyPair(version);
        }

        /// <summary>
        /// Gets the public key as an object.
        /// </summary>
        /// <returns>Returns a <see cref="Devolutions.Cryptography.PublicKey"/> holding a copy of the public key bytes.</returns>
        public PublicKey GetPublicKey()
        {
            if (this.PublicKey == null)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            return Devolutions.Cryptography.PublicKey.FromByteArray(this.PublicKey);
        }

        /// <summary>
        /// Gets the private key as an object.
        /// </summary>
        /// <returns>Returns a <see cref="Devolutions.Cryptography.PrivateKey"/> holding a copy of the private key bytes.</returns>
        public PrivateKey GetPrivateKey()
        {
            if (this.PrivateKey == null)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            return Devolutions.Cryptography.PrivateKey.FromByteArray(this.PrivateKey);
        }

        /// <summary>
        /// Gets the version of this key pair.
        /// </summary>
        /// <returns>Returns the stored <see cref="KeyVersion"/>, never <see cref="KeyVersion.Latest"/>.</returns>
        public KeyVersion GetVersion()
        {
            return (KeyVersion)Utils.GetVersion(this.PublicKey, DataType.Key);
        }
    }
}