namespace Devolutions.Cryptography
{
    using System;

    /// <summary>
    /// Devolutions Crypto Data Type.
    /// </summary>
    public enum DataType
    {
        /// <summary>
        /// Key
        /// </summary>
        Key = 1,

        /// <summary>
        /// Cipher
        /// </summary>
        Cipher = 2,

        /// <summary>
        /// Password Hash
        /// </summary>
        PasswordHash = 3,

        /// <summary>
        /// Password Hash
        /// </summary>
        [Obsolete("This value has been deprecated. Use DataType.PasswordHash instead.")]
        Hash = 3,

        /// <summary>
        /// A wrapped share. Used for secret sharing scheme.
        /// </summary>
        Share = 4,

        /// <summary>
        /// A wrapped key used to sign data.
        /// </summary>
        SigningKey = 5,

        /// <summary>
        /// A wrapped signature
        /// </summary>
        Signature = 6,

        /// <summary>
        /// TODO
        /// </summary>
        OnlineCiphertext = 7,

        /// <summary>
        /// Serialized key derivation parameters.
        /// </summary>
        KeyDerivation = 8,

        /// <summary>
        /// A blob containing key derivation parameters and an encrypted ciphertext.
        /// </summary>
        KdfEncryptedData = 9,

        /// <summary>
        /// A key encapsulation produced by <see cref="Managed.Encapsulate(byte[], KeyEncapsulationVersion)"/>.
        /// </summary>
        EncapsulatedKey = 10,
    }

    /// <summary>
    /// Devolutions Crypto Asymmetric Key Version.
    /// </summary>
    public enum KeyVersion
    {
        /// <summary>
        /// This is the latest classical version. (Currently X25519). Post-quantum keys are opt-in via <see cref="V2"/>.
        /// </summary>
        Latest = 0,

        /// <summary>
        /// X25519.
        /// </summary>
        V1 = 1,

        /// <summary>
        /// X-Wing hybrid post-quantum KEM (ML-KEM-768 + X25519).
        /// </summary>
        V2 = 2,
    }

    /// <summary>
    /// Devolutions Crypto Key Encapsulation Version.
    /// </summary>
    public enum KeyEncapsulationVersion
    {
        /// <summary>
        /// This is the latest version. (Currently X-Wing).
        /// </summary>
        Latest = 0,

        /// <summary>
        /// X-Wing hybrid post-quantum KEM (ML-KEM-768 + X25519), with HKDF-SHA-256 applied to the shared secret.
        /// </summary>
        V1 = 1,
    }

    /// <summary>
    /// Devolutions Crypto Password Hash Version.
    /// </summary>
    public enum PasswordHashVersion
    {
        /// <summary>
        /// This is the latest version. (Currently Argon2id)
        /// </summary>
        Latest = 0,

        /// <summary>
        /// PBKDF2-HMAC-SHA256.
        /// </summary>
        V1 = 1,

        /// <summary>
        /// Argon2id.
        /// </summary>
        V2 = 2,
    }

    /// <summary>
    /// Devolutions Crypto Cipher Version.
    /// </summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1707:Identifiers should not contain underscores", Justification = "V2_5 is not version 25")]
    public enum CipherTextVersion
    {
        /// <summary>
        /// This is the latest version. (Currently XChaCha20Poly1305)
        /// </summary>
        Latest = 0,

        /// <summary>
        /// Aes256CbcHmacSha256
        /// </summary>
        V1 = 1,

        /// <summary>
        /// XChaCha20Poly1305
        /// </summary>
        V2 = 2,

        /// <summary>
        /// XChaCha20Poly1305 with DeriveKey length fix
        /// </summary>
        V2_5 = 2,

        /// <summary>
        /// X-Wing hybrid post-quantum KEM (ML-KEM-768 + X25519) with XChaCha20Poly1305. Requires a <see cref="KeyVersion.V2"/> key.
        /// </summary>
        V3 = 3,
    }

    /// <summary>
    /// Devolutions Crypto Signature Version.
    /// </summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1707:Identifiers should not contain underscores", Justification = "V2_5 is not version 25")]
    public enum SignatureVersion
    {
        /// <summary>
        /// This is the latest version. (Currently ed25519)
        /// </summary>
        Latest = 0,

        /// <summary>
        /// ed25519
        /// </summary>
        V1 = 1,
    }

    /// <summary>
    /// Devolutions Crypto Signing Key Version.
    /// </summary>
    public enum SigningKeyVersion
    {
        /// <summary>
        /// This is the latest version. (Currently ed25519)
        /// </summary>
        Latest = 0,

        /// <summary>
        /// ed25519
        /// </summary>
        V1 = 1,
    }

    /// <summary>
    /// Devolutions Crypto Secret Sharing Version.
    /// </summary>
    public enum SecretSharingVersion
    {
        /// <summary>
        /// This is the latest version.
        /// </summary>
        Latest = 0,

        /// <summary>
        /// Shamir secret sharing.
        /// </summary>
        V1 = 1,
    }

    /// <summary>
    /// Devolutions Crypto Key Derivation Version.
    /// </summary>
    public enum KeyDerivationVersion
    {
        /// <summary>
        /// This is the latest version.
        /// </summary>
        Latest = 0,

        /// <summary>
        /// PBKDF2-HMAC-SHA256.
        /// </summary>
        V1 = 1,

        /// <summary>
        /// Argon2id.
        /// </summary>
        V2 = 2,
    }

    /// <summary>
    /// Devolutions Crypto Key Derivation Encrypted Data Version.
    /// </summary>
    public enum KdfEncryptedDataVersion
    {
        /// <summary>
        /// This is the latest version.
        /// </summary>
        Latest = 0,

        /// <summary>
        /// Key derivation parameters followed by a ciphertext.
        /// </summary>
        V1 = 1,
    }

    /// <summary>
    /// Devolutions Crypto Online Ciphertext Version.
    /// </summary>
    public enum OnlineCiphertextVersion
    {
        /// <summary>
        /// This is the latest version.
        /// </summary>
        Latest = 0,

        /// <summary>
        /// Chunked XChaCha20Poly1305.
        /// </summary>
        V1 = 1,
    }

    /// <summary>
    /// Enum containing the different error codes on the managed side.
    /// </summary>
    public enum ManagedError
    {
        /// <summary>
        /// Error when an invalid parameter was received. (Ex: Null Encryption Key)
        /// </summary>
        InvalidParameter,

        /// <summary>
        /// Error when the devolutions crypto native library version doesn't match the managed version.
        /// </summary>
        IncompatibleVersion,

        /// <summary>
        /// Error when the native library cannot be loaded
        /// </summary>
        NativeLibraryLoad,

        /// <summary>
        /// Error when the stream cannot be seek.
        /// </summary>
        CanNotSeekStream,

        /// <summary>
        /// Error when the stream cannot be read.
        /// </summary>
        CanNotReadStream,

        /// <summary>
        /// Unknown error.
        /// </summary>
        Error,
    }
}