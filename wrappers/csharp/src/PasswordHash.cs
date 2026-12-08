namespace Devolutions.Cryptography
{
    /// <summary>
    /// A hashed password, used to verify a password later.
    /// </summary>
    public sealed class PasswordHash
    {
        private readonly byte[] payload;

        private PasswordHash(byte[] payload)
        {
            this.payload = payload;
        }

        /// <summary>
        /// Deserialize a <see cref="PasswordHash"/> from a byte array. The header is validated.
        /// </summary>
        /// <param name="data">The serialized password hash.</param>
        /// <returns>Returns the deserialized <see cref="PasswordHash"/>.</returns>
        public static PasswordHash FromByteArray(byte[] data)
        {
            data = Utils.ValidatedCopy(data, DataType.PasswordHash);
            return new PasswordHash(data);
        }

        /// <summary>
        /// Hash a password.
        /// </summary>
        /// <param name="password">The password to hash.</param>
        /// <param name="version">The password hash version to use.</param>
        /// <returns>Returns the <see cref="PasswordHash"/>.</returns>
        public static PasswordHash Hash(byte[] password, PasswordHashVersion version = PasswordHashVersion.Latest)
        {
            return new PasswordHash(Managed.HashPassword(password, version));
        }

        /// <summary>
        /// Hash a password with the supplied <see cref="DerivationParameters"/>.
        /// </summary>
        /// <param name="password">The password to hash.</param>
        /// <param name="parameters">The derivation parameters to use.</param>
        /// <returns>Returns the <see cref="PasswordHash"/>.</returns>
        public static PasswordHash Hash(byte[] password, DerivationParameters parameters)
        {
            if (parameters == null)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            return new PasswordHash(Managed.HashPasswordWithParams(password, parameters.ToByteArray()));
        }

        /// <summary>
        /// Serialize the <see cref="PasswordHash"/> to a byte array.
        /// </summary>
        /// <returns>Returns a copy of the serialized password hash.</returns>
        public byte[] ToByteArray()
        {
            return (byte[])this.payload.Clone();
        }

        /// <summary>
        /// Gets the version of this password hash.
        /// </summary>
        /// <returns>Returns the stored <see cref="PasswordHashVersion"/>, never <see cref="PasswordHashVersion.Latest"/>.</returns>
        public PasswordHashVersion GetVersion()
        {
            return (PasswordHashVersion)Utils.GetVersion(this.payload, DataType.PasswordHash);
        }

        /// <summary>
        /// Verify a password against this hash.
        /// </summary>
        /// <param name="password">The password to verify.</param>
        /// <returns>Returns true if the password matches.</returns>
        public bool Verify(byte[] password)
        {
            return Managed.VerifyPassword(password, this.payload);
        }
    }
}
