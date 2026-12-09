//! Module for utils that does not use any of the Devolutions custom data types.

use base64::{
    Engine as _, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::TryRng;
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::online_ciphertext::OnlineCiphertextHeader;

use super::Argon2Parameters;
use super::DataType;
use super::Error;
use super::Header;
use super::Result;

/// Returns a random key of the specified length. Can also be used
///  whenever you need a random byte array, like for a salt.
/// # Arguments
///  * `length` - Length of the desired key.
/// # Example
/// ```
/// use devolutions_crypto::utils::generate_key;
///
/// let key = generate_key(32).expect("generate key shouldn't fail");;
/// assert_eq!(32, key.len());
/// ```
pub fn generate_key(length: usize) -> Result<Vec<u8>> {
    let mut key = vec![0u8; length];
    rand::rngs::SysRng
        .try_fill_bytes(&mut key)
        .map_err(|_| Error::RandomError)?;
    Ok(key)
}

/// Fills a fixed-size buffer directly from the operating system's CSPRNG.
///
/// Used for private key generation: drawing the bytes straight from the OS
/// avoids any intermediate userspace CSPRNG state that could be used to
/// reconstruct the key. The buffer is zeroized on drop.
pub(crate) fn random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0u8; N]);
    rand::rngs::SysRng
        .try_fill_bytes(bytes.as_mut_slice())
        .map_err(|_| Error::RandomError)?;
    Ok(bytes)
}

/// Derives a password or key into a new one using PBKDF2.
/// # Arguments
///  * `key` - The key or password to derive.
///  * `salt` - The cryptographic salt to be used to add randomness. Can be empty. Recommended size is 16 bytes.
///  * `iterations` - The number of time the key will be derived. A higher number is slower but harder to brute-force.
///    600,000 iterations are recommended for a password.
///  * `length` - Length of the desired key.
/// # Example
/// ```
/// use devolutions_crypto::utils::{derive_key_pbkdf2, generate_key};
/// let key = b"this is a secret password";
/// let salt = generate_key(16).expect("generate key shouldn't fail");;
/// let iterations = 600000;
/// let length = 32;
///
/// let new_key = derive_key_pbkdf2(key, &salt, iterations, length);
///
/// assert_eq!(32, new_key.len());
/// ```
pub fn derive_key_pbkdf2(key: &[u8], salt: &[u8], iterations: u32, length: usize) -> Vec<u8> {
    let mut new_key = vec![0u8; length];
    pbkdf2::<Hmac<Sha256>>(key, salt, iterations, &mut new_key)
        .expect("HMAC-SHA256 accepts keys of any length, so this cannot fail");
    new_key
}

/// Derives a password or key into a new one using Argon2.
/// # Arguments
///  * `key` - The key or password to derive.
///  * `parameters` - The `Argon2Parameters` to use.
/// # Example
/// ```
/// use devolutions_crypto::utils::{derive_key_argon2, generate_key};
/// use devolutions_crypto::Argon2Parameters;
/// let key = b"this is a secret password";
/// let parameters = Argon2Parameters::default();
///
/// let new_key = derive_key_argon2(key, &parameters).expect("default parameters should not fail");
///
/// assert_eq!(32, new_key.len());
/// ```
pub fn derive_key_argon2(key: &[u8], parameters: &Argon2Parameters) -> Result<Vec<u8>> {
    parameters.compute(key)
}

/// Only validate the header to make sure it is valid. Used to quickly determine if the data comes from the library.
/// # Arguments
///  * `data` - The data to verify.
///  * `data_type` - The type of the data.
/// # Returns
/// `true` if the header is valid, `false` if it is not.
/// # Example
/// ```
/// use devolutions_crypto::DataType;
/// use devolutions_crypto::ciphertext::{encrypt, CiphertextVersion};
/// use devolutions_crypto::utils::{generate_key, validate_header};
///
/// let key = generate_key(32).expect("generate key shouldn't fail");
/// let ciphertext: Vec<u8> = encrypt(b"test", &key, CiphertextVersion::Latest)
///     .expect("encryption shouldn't fail")
///     .into();
///
/// assert!(validate_header(&ciphertext, DataType::Ciphertext));
/// assert!(!validate_header(&ciphertext, DataType::PasswordHash));
/// assert!(!validate_header(&key, DataType::Ciphertext));
/// ```
pub fn validate_header(data: &[u8], data_type: DataType) -> bool {
    use super::ciphertext::Ciphertext;
    use super::derive_encrypt::KdfEncryptedData;
    use super::key::{PrivateKey, PublicKey};
    use super::password_hash::PasswordHash;
    use super::secret_sharing::Share;
    use super::signature::Signature;
    use super::signing_key::{SigningKeyPair, SigningPublicKey};

    if data.len() < Header::len() {
        return false;
    }

    match data_type {
        DataType::None => false,
        DataType::Ciphertext => Header::<Ciphertext>::try_from(&data[0..Header::len()]).is_ok(),
        DataType::PasswordHash => Header::<PasswordHash>::try_from(&data[0..Header::len()]).is_ok(),
        DataType::Key => {
            Header::<PrivateKey>::try_from(&data[0..Header::len()]).is_ok()
                || Header::<PublicKey>::try_from(&data[0..Header::len()]).is_ok()
        }
        DataType::SigningKey => {
            Header::<SigningKeyPair>::try_from(&data[0..Header::len()]).is_ok()
                || Header::<SigningPublicKey>::try_from(&data[0..Header::len()]).is_ok()
        }
        DataType::Share => Header::<Share>::try_from(&data[0..Header::len()]).is_ok(),
        DataType::Signature => Header::<Signature>::try_from(&data[0..Header::len()]).is_ok(),
        DataType::OnlineCiphertext => {
            Header::<OnlineCiphertextHeader>::try_from(&data[0..Header::len()]).is_ok()
        }
        DataType::KeyDerivation => {
            use super::key_derivation::DerivationParameters;
            Header::<DerivationParameters>::try_from(&data[0..Header::len()]).is_ok()
        }
        DataType::KdfEncryptedData => {
            Header::<KdfEncryptedData>::try_from(&data[0..Header::len()]).is_ok()
        }
        DataType::EncapsulatedKey => {
            use super::key_encapsulation::EncapsulatedKey;
            Header::<EncapsulatedKey>::try_from(&data[0..Header::len()]).is_ok()
        }
    }
}

/// Reads the version stored in the header of serialized data, without parsing the payload.
/// # Arguments
///  * `data` - The serialized data.
///  * `data_type` - The expected type of the data.
/// # Returns
/// The raw version number (1 for `V1`, 2 for `V2`, ...). A stored `0` (the `Latest` placeholder) is rejected with `Error::UnknownVersion`,
/// except for `DataType::OnlineCiphertext`, which has always been written with `0` for its first version and is reported as `1`.
/// Returns `Error::InvalidLength` if `data` is shorter than a header, and the header parsing errors
/// (`Error::InvalidSignature`, `Error::UnknownType`, `Error::UnknownSubtype`, `Error::UnknownVersion`, `Error::InvalidData`) if the header is not valid for `data_type`.
/// # Example
/// ```
/// use devolutions_crypto::DataType;
/// use devolutions_crypto::ciphertext::{encrypt, CiphertextVersion};
/// use devolutions_crypto::utils::{generate_key, get_version};
///
/// let key = generate_key(32).expect("generate key shouldn't fail");
/// let ciphertext: Vec<u8> = encrypt(b"test", &key, CiphertextVersion::V2)
///     .expect("encryption shouldn't fail")
///     .into();
///
/// assert_eq!(2, get_version(&ciphertext, DataType::Ciphertext).expect("header should be valid"));
/// assert!(get_version(&ciphertext, DataType::PasswordHash).is_err());
/// ```
pub fn get_version(data: &[u8], data_type: DataType) -> Result<u16> {
    use super::ciphertext::Ciphertext;
    use super::derive_encrypt::KdfEncryptedData;
    use super::key::PublicKey;
    use super::key_derivation::DerivationParameters;
    use super::key_encapsulation::EncapsulatedKey;
    use super::password_hash::PasswordHash;
    use super::secret_sharing::Share;
    use super::signature::Signature;
    use super::signing_key::SigningPublicKey;

    if data.len() < Header::len() {
        return Err(Error::InvalidLength);
    }

    let header = &data[0..Header::len()];

    let version: u16 = match data_type {
        DataType::None => return Err(Error::InvalidDataType),
        DataType::Ciphertext => Header::<Ciphertext>::try_from(header)?.version.into(),
        DataType::PasswordHash => Header::<PasswordHash>::try_from(header)?.version.into(),
        DataType::Key => Header::<PublicKey>::try_from(header)?.version.into(),
        DataType::SigningKey => Header::<SigningPublicKey>::try_from(header)?.version.into(),
        DataType::Share => Header::<Share>::try_from(header)?.version.into(),
        DataType::Signature => Header::<Signature>::try_from(header)?.version.into(),
        DataType::OnlineCiphertext => Header::<OnlineCiphertextHeader>::try_from(header)?
            .version
            .into(),
        DataType::KeyDerivation => Header::<DerivationParameters>::try_from(header)?
            .version
            .into(),
        DataType::KdfEncryptedData => Header::<KdfEncryptedData>::try_from(header)?.version.into(),
        DataType::EncapsulatedKey => Header::<EncapsulatedKey>::try_from(header)?.version.into(),
    };

    if version == 0 {
        return match data_type {
            DataType::OnlineCiphertext => Ok(1),
            _ => Err(Error::UnknownVersion),
        };
    }

    Ok(version)
}

/// Temporarly binded here for a specific use case, don't rely on this.
///
/// Copied and modified from:
/// <https://github.com/RustCrypto/password-hashing/blob/master/scrypt/src/simple.rs>
/// Because rand is outdated, I cannot use the crate directly
pub fn scrypt_simple(password: &[u8], salt: &[u8], log_n: u8, r: u32, p: u32) -> String {
    use byteorder::{ByteOrder, LittleEndian};

    let params = scrypt::Params::new(log_n, r, p).expect("params should be valid");

    // 256-bit derived key
    let mut dk = [0u8; 32];

    scrypt::scrypt(password, salt, &params, &mut dk)
        .expect("32 bytes always satisfy output length requirements");

    // usually 128 bytes is enough
    let mut result = String::with_capacity(128);
    result.push_str("$rscrypt$");
    if r < 256 && p < 256 {
        result.push_str("0$");
        let mut tmp = [0u8; 3];
        tmp[0] = log_n;
        tmp[1] = r as u8;
        tmp[2] = p as u8;
        result.push_str(&DEVO_BASE64.encode(tmp));
    } else {
        result.push_str("1$");
        let mut tmp = [0u8; 9];
        tmp[0] = log_n;
        LittleEndian::write_u32(&mut tmp[1..5], r);
        LittleEndian::write_u32(&mut tmp[5..9], p);
        result.push_str(&DEVO_BASE64.encode(tmp));
    }
    result.push('$');
    result.push_str(&DEVO_BASE64.encode(salt));
    result.push('$');
    result.push_str(&DEVO_BASE64.encode(dk));
    result.push('$');

    result
}

pub fn base64_encode(data: &[u8]) -> String {
    DEVO_BASE64.encode(data)
}

pub fn base64_encode_url(data: &[u8]) -> String {
    DEVO_BASE64_URLSAFE_NOPAD.encode(data)
}

pub fn base64_decode(data: &str) -> Result<Vec<u8>> {
    match DEVO_BASE64.decode(data) {
        Ok(d) => Ok(d),
        _ => Err(Error::InvalidData),
    }
}

pub fn base64_decode_url(data: &str) -> Result<Vec<u8>> {
    match DEVO_BASE64_URLSAFE_NOPAD.decode(data) {
        Ok(d) => Ok(d),
        _ => Err(Error::InvalidData),
    }
}

pub fn constant_time_equals(x: &[u8], y: &[u8]) -> bool {
    x.ct_eq(y).into()
}

const BASE64_CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_encode_padding(true)
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);

const BASE64_CONFIG_NO_PAD: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_encode_padding(false)
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);

const DEVO_BASE64: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, BASE64_CONFIG);
const DEVO_BASE64_URLSAFE_NOPAD: GeneralPurpose =
    GeneralPurpose::new(&alphabet::URL_SAFE, BASE64_CONFIG_NO_PAD);

#[test]
fn test_constant_time_equals() {
    let x: [u8; 3] = [0, 1, 2];
    let y: [u8; 3] = [4, 5, 6];
    let z: [u8; 4] = [0, 1, 2, 3];

    assert!(constant_time_equals(&x, &x));
    assert!(!constant_time_equals(&x, &y));
    assert!(!constant_time_equals(&x, &z));
    assert!(!constant_time_equals(&y, &x));
    assert!(constant_time_equals(&y, &y));
    assert!(!constant_time_equals(&y, &z));
    assert!(!constant_time_equals(&z, &x));
    assert!(!constant_time_equals(&z, &y));
    assert!(constant_time_equals(&z, &z));
}

#[test]
fn test_generate_key() {
    let size = 32;
    let key = generate_key(size).unwrap();

    assert_eq!(size, key.len());
    assert_ne!(vec![0u8; size], key);
}

#[test]
fn test_derive_key_pbkdf2() {
    let salt = b"salt";
    let key = b"key";
    let iterations = 100;
    let size = 32;

    let derived = derive_key_pbkdf2(key, salt, iterations, size);

    assert_eq!(size, derived.len());
    assert_ne!(vec![0u8; size], derived);
}

#[test]
fn test_validate_header() {
    use base64::engine::general_purpose::STANDARD;

    let valid_ciphertext = STANDARD.decode("DQwCAAAAAQA=").unwrap();
    let valid_password_hash = STANDARD.decode("DQwDAAAAAQA=").unwrap();
    let valid_share = STANDARD.decode("DQwEAAAAAQA=").unwrap();
    let valid_private_key = STANDARD.decode("DQwBAAEAAQA=").unwrap();
    let valid_public_key = STANDARD.decode("DQwBAAEAAQA=").unwrap();

    assert!(validate_header(&valid_ciphertext, DataType::Ciphertext));
    assert!(validate_header(
        &valid_password_hash,
        DataType::PasswordHash
    ));
    assert!(validate_header(&valid_share, DataType::Share));
    assert!(validate_header(&valid_private_key, DataType::Key));
    assert!(validate_header(&valid_public_key, DataType::Key));

    assert!(!validate_header(&valid_ciphertext, DataType::PasswordHash));

    let invalid_signature = STANDARD.decode("DAwBAAEAAQA=").unwrap();
    let invalid_type = STANDARD.decode("DQwIAAEAAQA=").unwrap();
    let invalid_subtype = STANDARD.decode("DQwBAAgAAQA=").unwrap();
    let invalid_version = STANDARD.decode("DQwBAAEACAA=").unwrap();

    assert!(!validate_header(&invalid_signature, DataType::Key));
    assert!(!validate_header(&invalid_type, DataType::Key));
    assert!(!validate_header(&invalid_subtype, DataType::Key));
    assert!(!validate_header(&invalid_version, DataType::Key));

    let not_long_enough = STANDARD.decode("DQwBAAEAAQ==").unwrap();

    assert!(!validate_header(&not_long_enough, DataType::Key));
}

#[test]
fn test_scrypt_simple() {
    // Regression vector: locks the scrypt output and the `$rscrypt$` format so any
    // future scrypt crate bump that changes the derived bytes is caught. This value
    // was verified byte-identical against scrypt 0.11 (the pre-bump version).
    let hash = scrypt_simple(b"password", b"devolutions-salt", 8, 8, 1);

    assert_eq!(
        hash,
        "$rscrypt$0$CAgB$ZGV2b2x1dGlvbnMtc2FsdA==$hIK4WZ1ct+CgcxYxMoi+lkk5RztS/EJBxxm0zmsNVY0=$"
    );
}
