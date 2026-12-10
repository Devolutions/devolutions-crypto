namespace Devolutions.Cryptography
{
    /// <summary>
    /// One share of a secret split with the secret sharing scheme.
    /// </summary>
    public sealed class Share
    {
        private readonly byte[] payload;

        private Share(byte[] payload)
        {
            this.payload = payload;
        }

        /// <summary>
        /// Deserialize a <see cref="Share"/> from a byte array. The header is validated.
        /// </summary>
        /// <param name="data">The serialized share.</param>
        /// <returns>Returns the deserialized <see cref="Share"/>.</returns>
        public static Share FromByteArray(byte[] data)
        {
            data = Utils.ValidatedCopy(data, DataType.Share);
            return new Share(data);
        }

        /// <summary>
        /// Generate shares of a new random secret.
        /// </summary>
        /// <param name="nbShares">The number of shares to generate.</param>
        /// <param name="threshold">The number of shares needed to recover the secret.</param>
        /// <param name="secretLength">The length of the secret in bytes.</param>
        /// <param name="version">The secret sharing version to use.</param>
        /// <returns>Returns the generated shares.</returns>
        public static Share[] Generate(int nbShares, int threshold, int secretLength, SecretSharingVersion version = SecretSharingVersion.Latest)
        {
            if (version != SecretSharingVersion.Latest && version != SecretSharingVersion.V1)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            if (nbShares < 0 || nbShares > byte.MaxValue || threshold < 0 || threshold > byte.MaxValue || secretLength < 0)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            byte[][] raw = Managed.GenerateSharedKey(nbShares, threshold, secretLength);
            Share[] shares = new Share[raw.Length];

            for (int i = 0; i < raw.Length; i++)
            {
                shares[i] = new Share(raw[i]);
            }

            return shares;
        }

        /// <summary>
        /// Recover the secret from enough shares.
        /// </summary>
        /// <param name="shares">The shares to join.</param>
        /// <returns>Returns the recovered secret.</returns>
        public static byte[] Join(Share[] shares)
        {
            if (shares == null)
            {
                throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
            }

            byte[][] raw = new byte[shares.Length][];

            for (int i = 0; i < shares.Length; i++)
            {
                if (shares[i] == null || shares[i].payload.Length < Utils.HeaderSize + 3)
                {
                    throw new DevolutionsCryptoException(ManagedError.InvalidParameter);
                }

                raw[i] = shares[i].payload;
            }

            return Managed.JoinShares(raw);
        }

        /// <summary>
        /// Serialize the <see cref="Share"/> to a byte array.
        /// </summary>
        /// <returns>Returns a copy of the serialized share.</returns>
        public byte[] ToByteArray()
        {
            return (byte[])this.payload.Clone();
        }

        /// <summary>
        /// Gets the version of this share.
        /// </summary>
        /// <returns>Returns the stored <see cref="SecretSharingVersion"/>, never <see cref="SecretSharingVersion.Latest"/>.</returns>
        public SecretSharingVersion GetVersion()
        {
            return (SecretSharingVersion)Utils.GetVersion(this.payload, DataType.Share);
        }
    }
}
