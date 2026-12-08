//! Module for symmetric/asymmetric encryption/decryption.
//!
//! This module contains everything related to encryption. You can use it to encrypt and decrypt data using either a shared key of a keypair.
//! Either way, the encryption will give you a `Ciphertext`, which has a method to decrypt it.
//!
//! ### Symmetric
//!
//! ```rust
//! use devolutions_crypto::utils::generate_key;
//! use devolutions_crypto::ciphertext::{ encrypt, CiphertextVersion, Ciphertext };
//!
//! let key: Vec<u8> = generate_key(32).expect("generate key shouldn't fail");
//!
//! let data = b"somesecretdata";
//!
//! let encrypted_data: Ciphertext = encrypt(data, &key, CiphertextVersion::Latest).expect("encryption shouldn't fail");
//!
//! let decrypted_data = encrypted_data.decrypt(&key).expect("The decryption shouldn't fail");
//!
//! assert_eq!(decrypted_data, data);
//! ```
//!
//! ### Asymmetric
//! Here, you will need a `PublicKey` to encrypt data and the corresponding
//! `PrivateKey` to decrypt it. You can generate them by using `generate_keypair`
//! in the [Key module](#key).
//!
//! ```rust
//! use devolutions_crypto::key::{generate_keypair, KeyVersion, KeyPair};
//! use devolutions_crypto::ciphertext::{ encrypt_asymmetric, CiphertextVersion, Ciphertext };
//!
//! let keypair: KeyPair = generate_keypair(KeyVersion::Latest);
//!
//! let data = b"somesecretdata";
//!
//! let encrypted_data: Ciphertext = encrypt_asymmetric(data, &keypair.public_key, CiphertextVersion::Latest).expect("encryption shouldn't fail");
//!
//! let decrypted_data = encrypted_data.decrypt_asymmetric(&keypair.private_key).expect("The decryption shouldn't fail");
//!
//! assert_eq!(decrypted_data, data);
//! ```

mod ciphertext_v1;
mod ciphertext_v2;
mod ciphertext_v3;

use super::CiphertextSubtype;
pub use super::CiphertextVersion;
use super::DataType;
use super::Error;
use super::Header;
use super::HeaderType;
use super::Result;

use super::key::{PrivateKey, PublicKey, SecretKey};

use ciphertext_v1::CiphertextV1;
use ciphertext_v2::{CiphertextV2Asymmetric, CiphertextV2Symmetric};
use ciphertext_v3::CiphertextV3Asymmetric;

use std::borrow::Borrow;
use std::convert::TryFrom;

#[cfg(feature = "wbindgen")]
use wasm_bindgen::prelude::*;

#[cfg(feature = "fuzz")]
use arbitrary::Arbitrary;

/// A versionned ciphertext. Can be either symmetric or asymmetric.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
#[cfg_attr(feature = "wbindgen", wasm_bindgen(inspectable))]
pub struct Ciphertext {
    pub(crate) header: Header<Ciphertext>,
    payload: CiphertextPayload,
}

impl HeaderType for Ciphertext {
    type Version = CiphertextVersion;
    type Subtype = CiphertextSubtype;

    fn data_type() -> DataType {
        DataType::Ciphertext
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "fuzz", derive(Arbitrary))]
enum CiphertextPayload {
    V1(CiphertextV1),
    V2Symmetric(CiphertextV2Symmetric),
    V2Asymmetric(CiphertextV2Asymmetric),
    V3Asymmetric(CiphertextV3Asymmetric),
}

/// Returns a `Ciphertext` from cleartext data and a key.
/// # Arguments
///  * `data` - The data to encrypt.
///  * `key` - The key to use. The recommended size is 32 bytes.
///  * `version` - Version of the library to encrypt with. Use `CiphertextVersion::Latest` if you're not dealing with shared data.
/// # Returns
/// Returns a `Ciphertext` containing the encrypted data.
/// # Example
/// ```rust
/// use devolutions_crypto::ciphertext::{ encrypt, CiphertextVersion };
///
/// let data = b"somesecretdata";
/// let key = b"somesecretkey";
///
/// let encrypted_data = encrypt(data, key, CiphertextVersion::Latest).unwrap();
/// ```
pub fn encrypt(data: &[u8], key: &[u8], version: CiphertextVersion) -> Result<Ciphertext> {
    encrypt_with_raw_key(data, key, version)
}

/// Returns a `Ciphertext` from cleartext data and a key.
/// # Arguments
///  * `data` - The data to encrypt.
///  * `key` - The key to use. The recommended size is 32 bytes.
///  * `version` - Version of the library to encrypt with. Use `CiphertextVersion::Latest` if you're not dealing with shared data.
/// # Returns
/// Returns a `Ciphertext` containing the encrypted data.
/// # Example
/// ```rust
/// use devolutions_crypto::ciphertext::{ encrypt_with_raw_key, CiphertextVersion };
///
/// let data = b"somesecretdata";
/// let key = b"somesecretkey";
///
/// let encrypted_data = encrypt_with_raw_key(data, key, CiphertextVersion::Latest).unwrap();
/// ```
pub fn encrypt_with_raw_key(
    data: &[u8],
    key: &[u8],
    version: CiphertextVersion,
) -> Result<Ciphertext> {
    encrypt_with_aad(data, key, [].as_slice(), version)
}

/// Returns a `Ciphertext` from cleartext data and a key.
/// # Arguments
///  * `data` - The data to encrypt.
///  * `key` - The key to use. The recommended size is 32 bytes.
///  * `aad` - Additionnal data to authenticate alongside the ciphertext.
///  * `version` - Version of the library to encrypt with. Use `CiphertextVersion::Latest` if you're not dealing with shared data.
/// # Returns
/// Returns a `Ciphertext` containing the encrypted data, which also authenticates the `aad` argument.
/// # Example
/// ```rust
/// use devolutions_crypto::ciphertext::{ encrypt_with_aad, CiphertextVersion };
///
/// let data = b"somesecretdata";
/// let key = b"somesecretkey";
/// let aad = b"somepublicdata";
///
/// let encrypted_data = encrypt_with_aad(data, key, aad, CiphertextVersion::Latest).unwrap();
/// ```
pub fn encrypt_with_aad(
    data: &[u8],
    key: &[u8],
    aad: &[u8],
    version: CiphertextVersion,
) -> Result<Ciphertext> {
    let mut header = Header::default();

    header.data_subtype = CiphertextSubtype::Symmetric;

    let payload = match version {
        CiphertextVersion::V1 => {
            header.version = CiphertextVersion::V1;
            CiphertextPayload::V1(CiphertextV1::encrypt(data, key, aad, &header)?)
        }
        CiphertextVersion::V2 | CiphertextVersion::Latest => {
            header.version = CiphertextVersion::V2;
            CiphertextPayload::V2Symmetric(CiphertextV2Symmetric::encrypt(data, key, aad, &header)?)
        }
        // V3 is asymmetric only.
        CiphertextVersion::V3 => return Err(Error::UnknownVersion),
    };

    Ok(Ciphertext { header, payload })
}

/// Returns a `Ciphertext` from cleartext data and a `PublicKey`.
/// You will need the corresponding `PrivateKey` to decrypt it.
/// # Arguments
///  * `data` - The data to encrypt.
///  * `public_key` - The `PublicKey` to use. Use `generate_keypair` to generate a keypair.
///  * `version` - Version of the library to encrypt with. Use `CiphertextVersion::Latest` if you're not dealing with shared data.
///    `CiphertextVersion::V2` (and `Latest`) requires a `KeyVersion::V1` key; `CiphertextVersion::V3` requires a `KeyVersion::V2` key.
///    A mismatched key returns `Error::InvalidDataType`.
/// # Returns
/// Returns a `Ciphertext` containing the encrypted data.
/// # Example
/// ```rust
/// use devolutions_crypto::ciphertext::{ encrypt_asymmetric, CiphertextVersion };
/// use devolutions_crypto::key::{ generate_keypair, KeyVersion };
///
/// let data = b"somesecretdata";
/// let keypair = generate_keypair(KeyVersion::Latest);
///
/// let encrypted_data = encrypt_asymmetric(data, &keypair.public_key, CiphertextVersion::Latest).unwrap();
/// ```
pub fn encrypt_asymmetric(
    data: &[u8],
    public_key: &PublicKey,
    version: CiphertextVersion,
) -> Result<Ciphertext> {
    encrypt_asymmetric_with_aad(data, public_key, [].as_slice(), version)
}

/// Returns a `Ciphertext` from cleartext data and a `PublicKey`.
/// You will need the corresponding `PrivateKey` to decrypt it.
/// # Arguments
///  * `data` - The data to encrypt.
///  * `public_key` - The `PublicKey` to use. Use `generate_keypair` to generate a keypair.
///  * `aad` - Additionnal data to authenticate alongside the ciphertext.
///  * `version` - Version of the library to encrypt with. Use `CiphertextVersion::Latest` if you're not dealing with shared data.
///    `CiphertextVersion::V2` (and `Latest`) requires a `KeyVersion::V1` key; `CiphertextVersion::V3` requires a `KeyVersion::V2` key.
///    A mismatched key returns `Error::InvalidDataType`.
/// # Returns
/// Returns a `Ciphertext` containing the encrypted data.
/// # Example
/// ```rust
/// use devolutions_crypto::ciphertext::{ encrypt_asymmetric_with_aad, CiphertextVersion };
/// use devolutions_crypto::key::{ generate_keypair, KeyVersion };
///
/// let data = b"somesecretdata";
/// let aad = b"somepublicdata";
/// let keypair = generate_keypair(KeyVersion::Latest);
///
/// let encrypted_data = encrypt_asymmetric_with_aad(data, &keypair.public_key, aad, CiphertextVersion::Latest).unwrap();
/// ```
pub fn encrypt_asymmetric_with_aad(
    data: &[u8],
    public_key: &PublicKey,
    aad: &[u8],
    version: CiphertextVersion,
) -> Result<Ciphertext> {
    let mut header = Header::default();

    header.data_subtype = CiphertextSubtype::Asymmetric;

    let payload = match version {
        CiphertextVersion::V2 | CiphertextVersion::Latest => {
            header.version = CiphertextVersion::V2;
            CiphertextPayload::V2Asymmetric(CiphertextV2Asymmetric::encrypt(
                data, public_key, aad, &header,
            )?)
        }
        CiphertextVersion::V3 => {
            header.version = CiphertextVersion::V3;
            CiphertextPayload::V3Asymmetric(CiphertextV3Asymmetric::encrypt(
                data, public_key, aad, &header,
            )?)
        }
        _ => return Err(Error::UnknownVersion),
    };

    Ok(Ciphertext { header, payload })
}

/// Returns a `Ciphertext` from cleartext data and a `SecretKey`.
/// # Arguments
///  * `data` - The data to encrypt.
///  * `key` - The `SecretKey` to use. Generate one with `generate_secret_key`.
///  * `version` - Version of the library to encrypt with. Use `CiphertextVersion::Latest` if you're not dealing with shared data.
/// # Returns
/// Returns a `Ciphertext` containing the encrypted data.
/// # Example
/// ```rust
/// use devolutions_crypto::ciphertext::{ encrypt_with_secret_key, CiphertextVersion };
/// use devolutions_crypto::key::{ generate_secret_key, KeyVersion };
///
/// let data = b"somesecretdata";
/// let key = generate_secret_key(KeyVersion::Latest);
///
/// let encrypted_data = encrypt_with_secret_key(data, &key, CiphertextVersion::Latest).unwrap();
/// ```
pub fn encrypt_with_secret_key(
    data: &[u8],
    key: &SecretKey,
    version: CiphertextVersion,
) -> Result<Ciphertext> {
    encrypt(data, key.as_bytes(), version)
}

/// Returns a `Ciphertext` from cleartext data and a `SecretKey` with additional authenticated data.
/// # Arguments
///  * `data` - The data to encrypt.
///  * `key` - The `SecretKey` to use. Generate one with `generate_secret_key`.
///  * `aad` - Additional data to authenticate alongside the ciphertext.
///  * `version` - Version of the library to encrypt with. Use `CiphertextVersion::Latest` if you're not dealing with shared data.
/// # Returns
/// Returns a `Ciphertext` containing the encrypted data, which also authenticates the `aad` argument.
/// # Example
/// ```rust
/// use devolutions_crypto::ciphertext::{ encrypt_with_secret_key_and_aad, CiphertextVersion };
/// use devolutions_crypto::key::{ generate_secret_key, KeyVersion };
///
/// let data = b"somesecretdata";
/// let aad = b"somepublicdata";
/// let key = generate_secret_key(KeyVersion::Latest);
///
/// let encrypted_data = encrypt_with_secret_key_and_aad(data, &key, aad, CiphertextVersion::Latest).unwrap();
/// ```
pub fn encrypt_with_secret_key_and_aad(
    data: &[u8],
    key: &SecretKey,
    aad: &[u8],
    version: CiphertextVersion,
) -> Result<Ciphertext> {
    encrypt_with_aad(data, key.as_bytes(), aad, version)
}

impl Ciphertext {
    /// Decrypt the data blob using a key.
    /// # Arguments
    ///  * `key` - Key to use. The recommended size is 32 bytes.
    /// # Returns
    /// Returns the decrypted data.
    /// # Example
    /// ```rust
    /// use devolutions_crypto::ciphertext::{ encrypt, CiphertextVersion};
    ///
    /// let data = b"somesecretdata";
    /// let key = b"somesecretkey";
    ///
    /// let encrypted_data = encrypt(data, key, CiphertextVersion::Latest).unwrap();
    /// let decrypted_data = encrypted_data.decrypt(key).unwrap();
    ///
    /// assert_eq!(data.to_vec(), decrypted_data);
    ///```
    pub fn decrypt(&self, key: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_with_raw_key(key)
    }

    /// Decrypt the data blob using a key.
    /// # Arguments
    ///  * `key` - Key to use. The recommended size is 32 bytes.
    /// # Returns
    /// Returns the decrypted data.
    /// # Example
    /// ```rust
    /// use devolutions_crypto::ciphertext::{ encrypt_with_raw_key, CiphertextVersion};
    ///
    /// let data = b"somesecretdata";
    /// let key = b"somesecretkey";
    ///
    /// let encrypted_data = encrypt_with_raw_key(data, key, CiphertextVersion::Latest).unwrap();
    /// let decrypted_data = encrypted_data.decrypt_with_raw_key(key).unwrap();
    ///
    /// assert_eq!(data.to_vec(), decrypted_data);
    ///```
    pub fn decrypt_with_raw_key(&self, key: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_with_aad(key, [].as_slice())
    }

    /// Decrypt the data blob using a key.
    /// # Arguments
    ///  * `key` - Key to use. The recommended size is 32 bytes.
    ///  * `aad` - Additionnal data to authenticate alongside the ciphertext.
    /// # Returns
    /// Returns the decrypted data.
    /// # Example
    /// ```rust
    /// use devolutions_crypto::ciphertext::{ encrypt_with_aad, CiphertextVersion};
    ///
    /// let data = b"somesecretdata";
    /// let key = b"somesecretkey";
    /// let aad = b"somepublicdata";
    ///
    /// let encrypted_data = encrypt_with_aad(data, key, aad, CiphertextVersion::Latest).unwrap();
    /// let decrypted_data = encrypted_data.decrypt_with_aad(key, aad).unwrap();
    ///
    /// assert_eq!(data.to_vec(), decrypted_data);
    ///```
    pub fn decrypt_with_aad(&self, key: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        match &self.payload {
            CiphertextPayload::V1(x) => x.decrypt(key, aad, &self.header),
            CiphertextPayload::V2Symmetric(x) => x.decrypt(key, aad, &self.header),
            _ => Err(Error::InvalidDataType),
        }
    }

    /// Decrypt the data blob using a `PrivateKey`.
    /// # Arguments
    ///  * `private_key` - Key to use. Must be the one in the same keypair as the `PublicKey` used for encryption.
    /// # Returns
    /// Returns the decrypted data.
    /// # Example
    /// ```rust
    /// use devolutions_crypto::ciphertext::{ encrypt_asymmetric, CiphertextVersion };
    /// use devolutions_crypto::key::{ generate_keypair, KeyVersion };
    ///
    /// let data = b"somesecretdata";
    /// let keypair = generate_keypair(KeyVersion::Latest);
    ///
    /// let encrypted_data = encrypt_asymmetric(data, &keypair.public_key, CiphertextVersion::Latest).unwrap();
    /// let decrypted_data = encrypted_data.decrypt_asymmetric(&keypair.private_key).unwrap();
    ///
    /// assert_eq!(decrypted_data, data);
    ///```
    pub fn decrypt_asymmetric(&self, private_key: &PrivateKey) -> Result<Vec<u8>> {
        self.decrypt_asymmetric_with_aad(private_key, [].as_slice())
    }

    /// Decrypt the data blob using a `PrivateKey`.
    /// # Arguments
    ///  * `private_key` - Key to use. Must be the one in the same keypair as the `PublicKey` used for encryption.
    ///  * `aad` - Additionnal data to authenticate alongside the ciphertext.
    /// # Returns
    /// Returns the decrypted data.
    /// # Example
    /// ```rust
    /// use devolutions_crypto::ciphertext::{ encrypt_asymmetric_with_aad, CiphertextVersion };
    /// use devolutions_crypto::key::{ generate_keypair, KeyVersion };
    ///
    /// let data = b"somesecretdata";
    /// let keypair = generate_keypair(KeyVersion::Latest);
    /// let aad = b"somepublicdata";
    ///
    /// let encrypted_data = encrypt_asymmetric_with_aad(data, &keypair.public_key, aad, CiphertextVersion::Latest).unwrap();
    /// let decrypted_data = encrypted_data.decrypt_asymmetric_with_aad(&keypair.private_key, aad).unwrap();
    ///
    /// assert_eq!(decrypted_data, data);
    ///```
    pub fn decrypt_asymmetric_with_aad(
        &self,
        private_key: &PrivateKey,
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        match &self.payload {
            CiphertextPayload::V2Asymmetric(x) => x.decrypt(private_key, aad, &self.header),
            CiphertextPayload::V3Asymmetric(x) => x.decrypt(private_key, aad, &self.header),
            CiphertextPayload::V1(_) => Err(Error::UnknownVersion),
            _ => Err(Error::InvalidDataType),
        }
    }

    /// Decrypt the data blob using a `SecretKey`.
    /// # Arguments
    ///  * `key` - The `SecretKey` used for encryption.
    /// # Returns
    /// Returns the decrypted data.
    /// # Example
    /// ```rust
    /// use devolutions_crypto::ciphertext::{ encrypt_with_secret_key, CiphertextVersion };
    /// use devolutions_crypto::key::{ generate_secret_key, KeyVersion };
    ///
    /// let data = b"somesecretdata";
    /// let key = generate_secret_key(KeyVersion::Latest);
    ///
    /// let encrypted_data = encrypt_with_secret_key(data, &key, CiphertextVersion::Latest).unwrap();
    /// let decrypted_data = encrypted_data.decrypt_with_secret_key(&key).unwrap();
    ///
    /// assert_eq!(decrypted_data, data);
    ///```
    pub fn decrypt_with_secret_key(&self, key: &SecretKey) -> Result<Vec<u8>> {
        self.decrypt(key.as_bytes())
    }

    /// Decrypt the data blob using a `SecretKey` and additional authenticated data.
    /// # Arguments
    ///  * `key` - The `SecretKey` used for encryption.
    ///  * `aad` - Additional data to authenticate alongside the ciphertext.
    /// # Returns
    /// Returns the decrypted data.
    /// # Example
    /// ```rust
    /// use devolutions_crypto::ciphertext::{ encrypt_with_secret_key_and_aad, CiphertextVersion };
    /// use devolutions_crypto::key::{ generate_secret_key, KeyVersion };
    ///
    /// let data = b"somesecretdata";
    /// let aad = b"somepublicdata";
    /// let key = generate_secret_key(KeyVersion::Latest);
    ///
    /// let encrypted_data = encrypt_with_secret_key_and_aad(data, &key, aad, CiphertextVersion::Latest).unwrap();
    /// let decrypted_data = encrypted_data.decrypt_with_secret_key_and_aad(&key, aad).unwrap();
    ///
    /// assert_eq!(decrypted_data, data);
    ///```
    pub fn decrypt_with_secret_key_and_aad(&self, key: &SecretKey, aad: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_with_aad(key.as_bytes(), aad)
    }
}

impl From<Ciphertext> for Vec<u8> {
    /// Serialize the structure into a `Vec<u8>`, for storage, transmission or use in another language.
    fn from(data: Ciphertext) -> Self {
        let mut header: Self = data.header.borrow().into();
        let mut payload: Self = data.payload.into();
        header.append(&mut payload);
        header
    }
}

impl TryFrom<&[u8]> for Ciphertext {
    type Error = Error;

    /// Parses the data. Can return an Error of the data is invalid or unrecognized.
    fn try_from(data: &[u8]) -> Result<Self> {
        if data.len() < Header::len() {
            return Err(Error::InvalidLength);
        };

        let header = Header::try_from(&data[0..Header::len()])?;

        let payload = match header.version {
            CiphertextVersion::V1 => {
                CiphertextPayload::V1(CiphertextV1::try_from(&data[Header::len()..])?)
            }
            CiphertextVersion::V2 => match header.data_subtype {
                CiphertextSubtype::Symmetric | CiphertextSubtype::None => {
                    CiphertextPayload::V2Symmetric(CiphertextV2Symmetric::try_from(
                        &data[Header::len()..],
                    )?)
                }
                CiphertextSubtype::Asymmetric => CiphertextPayload::V2Asymmetric(
                    CiphertextV2Asymmetric::try_from(&data[Header::len()..])?,
                ),
            },
            CiphertextVersion::V3 => match header.data_subtype {
                CiphertextSubtype::Asymmetric => CiphertextPayload::V3Asymmetric(
                    CiphertextV3Asymmetric::try_from(&data[Header::len()..])?,
                ),
                _ => return Err(Error::InvalidDataType),
            },
            _ => return Err(Error::UnknownVersion),
        };

        Ok(Self { header, payload })
    }
}

impl From<CiphertextPayload> for Vec<u8> {
    fn from(data: CiphertextPayload) -> Self {
        match data {
            CiphertextPayload::V1(x) => x.into(),
            CiphertextPayload::V2Symmetric(x) => x.into(),
            CiphertextPayload::V2Asymmetric(x) => x.into(),
            CiphertextPayload::V3Asymmetric(x) => x.into(),
        }
    }
}

#[test]
fn encrypt_decrypt_test() {
    let key = "0123456789abcdefghijkl".as_bytes();
    let data = "This is a very complex string of character that we need to encrypt".as_bytes();

    let encrypted = encrypt(data, key, CiphertextVersion::Latest).unwrap();

    let encrypted: Vec<u8> = encrypted.into();

    let encrypted = Ciphertext::try_from(encrypted.as_slice()).unwrap();
    let decrypted = encrypted.decrypt(key).unwrap();

    assert_eq!(decrypted, data);
}

#[test]
fn encrypt_decrypt_aad_test() {
    let key = b"0123456789abcdefghijkl";
    let data = b"This is a very complex string of character that we need to encrypt";
    let aad = b"This is some public data that we want to authenticate";
    let wrong_aad = b"this is some public data that we want to authenticate";

    let encrypted = encrypt_with_aad(data, key, aad, CiphertextVersion::Latest).unwrap();

    let encrypted: Vec<u8> = encrypted.into();

    let encrypted = Ciphertext::try_from(encrypted.as_slice()).unwrap();
    let decrypted = encrypted.decrypt_with_aad(key, aad).unwrap();

    assert_eq!(decrypted, data);

    let decrypted = encrypted.decrypt_with_aad(key, wrong_aad);

    assert!(decrypted.is_err());

    let decrypted = encrypted.decrypt(key);

    assert!(decrypted.is_err());
}

#[test]
fn encrypt_decrypt_v1_test() {
    let key = "0123456789abcdefghijkl".as_bytes();
    let data = "This is a very complex string of character that we need to encrypt".as_bytes();

    let encrypted = encrypt(data, key, CiphertextVersion::V1).unwrap();

    assert_eq!(encrypted.header.version, CiphertextVersion::V1);
    let encrypted: Vec<u8> = encrypted.into();

    let encrypted = Ciphertext::try_from(encrypted.as_slice()).unwrap();
    let decrypted = encrypted.decrypt(key).unwrap();

    assert_eq!(decrypted, data);
}

#[test]
fn encrypt_decrypt_aad_v1_test() {
    let key = b"0123456789abcdefghijkl";
    let data = b"This is a very complex string of character that we need to encrypt";
    let aad = b"This is some public data that we want to authenticate";
    let wrong_aad = b"this is some public data that we want to authenticate";

    let encrypted = encrypt_with_aad(data, key, aad, CiphertextVersion::V1).unwrap();

    let encrypted: Vec<u8> = encrypted.into();

    let encrypted = Ciphertext::try_from(encrypted.as_slice()).unwrap();
    let decrypted = encrypted.decrypt_with_aad(key, aad).unwrap();

    assert_eq!(decrypted, data);

    let decrypted = encrypted.decrypt_with_aad(key, wrong_aad);

    assert!(decrypted.is_err());

    let decrypted = encrypted.decrypt(key);

    assert!(decrypted.is_err());
}

#[test]
fn encrypt_decrypt_v2_test() {
    let key = "0123456789abcdefghijkl".as_bytes();
    let data = "This is a very complex string of character that we need to encrypt".as_bytes();

    let encrypted = encrypt(data, key, CiphertextVersion::V2).unwrap();

    assert_eq!(encrypted.header.version, CiphertextVersion::V2);
    let encrypted: Vec<u8> = encrypted.into();

    let encrypted = Ciphertext::try_from(encrypted.as_slice()).unwrap();
    let decrypted = encrypted.decrypt(key).unwrap();

    assert_eq!(decrypted, data);
}

#[test]
fn encrypt_decrypt_aad_v2_test() {
    let key = b"0123456789abcdefghijkl";
    let data = b"This is a very complex string of character that we need to encrypt";
    let aad = b"This is some public data that we want to authenticate";
    let wrong_aad = b"this is some public data that we want to authenticate";

    let encrypted = encrypt_with_aad(data, key, aad, CiphertextVersion::V2).unwrap();

    let encrypted: Vec<u8> = encrypted.into();

    let encrypted = Ciphertext::try_from(encrypted.as_slice()).unwrap();
    let decrypted = encrypted.decrypt_with_aad(key, aad).unwrap();

    assert_eq!(decrypted, data);

    let decrypted = encrypted.decrypt_with_aad(key, wrong_aad);

    assert!(decrypted.is_err());

    let decrypted = encrypted.decrypt(key);

    assert!(decrypted.is_err());
}

#[test]
fn asymmetric_test() {
    use super::key::{KeyVersion, generate_keypair};

    let test_plaintext = b"this is a test data";

    let keypair = generate_keypair(KeyVersion::Latest);

    let encrypted_data = encrypt_asymmetric(
        test_plaintext,
        &keypair.public_key,
        CiphertextVersion::Latest,
    )
    .unwrap();

    let encrypted_data_vec: Vec<u8> = encrypted_data.into();

    assert_ne!(encrypted_data_vec.len(), 0);

    let encrypted_data = Ciphertext::try_from(encrypted_data_vec.as_slice()).unwrap();

    let decrypted_data = encrypted_data
        .decrypt_asymmetric(&keypair.private_key)
        .unwrap();

    assert_eq!(decrypted_data, test_plaintext);
}

#[test]
fn asymmetric_aad_test() {
    use super::key::{KeyVersion, generate_keypair};

    let test_plaintext = b"this is a test data";
    let aad = b"This is some public data that we want to authenticate";
    let wrong_aad = b"this is some public data that we want to authenticate";

    let keypair = generate_keypair(KeyVersion::Latest);

    let encrypted_data = encrypt_asymmetric_with_aad(
        test_plaintext,
        &keypair.public_key,
        aad,
        CiphertextVersion::Latest,
    )
    .unwrap();

    let encrypted_data_vec: Vec<u8> = encrypted_data.into();

    assert_ne!(encrypted_data_vec.len(), 0);

    let encrypted_data = Ciphertext::try_from(encrypted_data_vec.as_slice()).unwrap();

    let decrypted_data = encrypted_data
        .decrypt_asymmetric_with_aad(&keypair.private_key, aad)
        .unwrap();

    assert_eq!(decrypted_data, test_plaintext);

    let decrypted = encrypted_data.decrypt_asymmetric_with_aad(&keypair.private_key, wrong_aad);

    assert!(decrypted.is_err());

    let decrypted = encrypted_data.decrypt_asymmetric(&keypair.private_key);

    assert!(decrypted.is_err());
}

#[test]
fn asymmetric_test_v2() {
    use super::key::{KeyVersion, generate_keypair};

    let test_plaintext = b"this is a test data";

    let keypair = generate_keypair(KeyVersion::V1);

    let encrypted_data =
        encrypt_asymmetric(test_plaintext, &keypair.public_key, CiphertextVersion::V2).unwrap();

    assert_eq!(encrypted_data.header.version, CiphertextVersion::V2);
    let encrypted_data_vec: Vec<u8> = encrypted_data.into();

    assert_ne!(encrypted_data_vec.len(), 0);

    let encrypted_data = Ciphertext::try_from(encrypted_data_vec.as_slice()).unwrap();

    let decrypted_data = encrypted_data
        .decrypt_asymmetric(&keypair.private_key)
        .unwrap();

    assert_eq!(decrypted_data, test_plaintext);
}

#[test]
fn asymmetric_aad_test_v2() {
    use super::key::{KeyVersion, generate_keypair};

    let test_plaintext = b"this is a test data";
    let aad = b"This is some public data that we want to authenticate";
    let wrong_aad = b"this is some public data that we want to authenticate";

    let keypair = generate_keypair(KeyVersion::V1);

    let encrypted_data = encrypt_asymmetric_with_aad(
        test_plaintext,
        &keypair.public_key,
        aad,
        CiphertextVersion::V2,
    )
    .unwrap();

    let encrypted_data_vec: Vec<u8> = encrypted_data.into();

    assert_ne!(encrypted_data_vec.len(), 0);

    let encrypted_data = Ciphertext::try_from(encrypted_data_vec.as_slice()).unwrap();

    let decrypted_data = encrypted_data
        .decrypt_asymmetric_with_aad(&keypair.private_key, aad)
        .unwrap();

    assert_eq!(decrypted_data, test_plaintext);

    let decrypted = encrypted_data.decrypt_asymmetric_with_aad(&keypair.private_key, wrong_aad);

    assert!(decrypted.is_err());

    let decrypted = encrypted_data.decrypt_asymmetric(&keypair.private_key);

    assert!(decrypted.is_err());
}

#[test]
fn encrypt_decrypt_with_secret_key() {
    use super::key::{KeyVersion, generate_secret_key};

    let data = b"somesecretdata";
    let key = generate_secret_key(KeyVersion::Latest);

    let encrypted = encrypt_with_secret_key(data, &key, CiphertextVersion::Latest).unwrap();
    let decrypted = encrypted.decrypt_with_secret_key(&key).unwrap();

    assert_eq!(decrypted, data);
}

#[test]
fn encrypt_decrypt_with_secret_key_aad() {
    use super::key::{KeyVersion, generate_secret_key};

    let data = b"somesecretdata";
    let aad = b"somepublicdata";
    let wrong_aad = b"somewrongdata";
    let key = generate_secret_key(KeyVersion::Latest);

    let encrypted =
        encrypt_with_secret_key_and_aad(data, &key, aad, CiphertextVersion::Latest).unwrap();
    let decrypted = encrypted
        .decrypt_with_secret_key_and_aad(&key, aad)
        .unwrap();

    assert_eq!(decrypted, data);

    assert!(
        encrypted
            .decrypt_with_secret_key_and_aad(&key, wrong_aad)
            .is_err()
    );
    assert!(encrypted.decrypt_with_secret_key(&key).is_err());
}

#[test]
fn encrypt_decrypt_with_secret_key_v1() {
    use super::key::{KeyVersion, generate_secret_key};

    let data = b"somesecretdata";
    let key = generate_secret_key(KeyVersion::Latest);

    let encrypted = encrypt_with_secret_key(data, &key, CiphertextVersion::V1).unwrap();

    assert_eq!(encrypted.header.version, CiphertextVersion::V1);

    let encrypted_bytes: Vec<u8> = encrypted.into();
    let encrypted = Ciphertext::try_from(encrypted_bytes.as_slice()).unwrap();
    let decrypted = encrypted.decrypt_with_secret_key(&key).unwrap();

    assert_eq!(decrypted, data);
}

#[test]
fn encrypt_decrypt_with_secret_key_v2() {
    use super::key::{KeyVersion, generate_secret_key};

    let data = b"somesecretdata";
    let key = generate_secret_key(KeyVersion::Latest);

    let encrypted = encrypt_with_secret_key(data, &key, CiphertextVersion::V2).unwrap();

    assert_eq!(encrypted.header.version, CiphertextVersion::V2);

    let encrypted_bytes: Vec<u8> = encrypted.into();
    let encrypted = Ciphertext::try_from(encrypted_bytes.as_slice()).unwrap();
    let decrypted = encrypted.decrypt_with_secret_key(&key).unwrap();

    assert_eq!(decrypted, data);
}

#[test]
fn asymmetric_v3_test() {
    use super::key::{KeyVersion, generate_keypair};

    let test_plaintext = b"this is a test data";

    let keypair = generate_keypair(KeyVersion::V2);

    let encrypted_data =
        encrypt_asymmetric(test_plaintext, &keypair.public_key, CiphertextVersion::V3).unwrap();
    assert_eq!(encrypted_data.header.version, CiphertextVersion::V3);
    assert_eq!(
        encrypted_data.header.data_subtype,
        CiphertextSubtype::Asymmetric
    );

    let encrypted_data_vec: Vec<u8> = encrypted_data.into();

    // Header + X-Wing ciphertext + nonce + data + Poly1305 tag
    assert_eq!(
        encrypted_data_vec.len(),
        8 + 1120 + 24 + test_plaintext.len() + 16
    );

    let encrypted_data = Ciphertext::try_from(encrypted_data_vec.as_slice()).unwrap();

    let decrypted_data = encrypted_data
        .decrypt_asymmetric(&keypair.private_key)
        .unwrap();

    assert_eq!(decrypted_data, test_plaintext);

    // A deserialized private key decrypts too.
    let private_bytes: Vec<u8> = keypair.private_key.into();
    let private_key = PrivateKey::try_from(private_bytes.as_slice()).unwrap();
    assert_eq!(
        encrypted_data.decrypt_asymmetric(&private_key).unwrap(),
        test_plaintext
    );
}

#[test]
fn asymmetric_v3_aad_test() {
    use super::key::{KeyVersion, generate_keypair};

    let test_plaintext = b"this is a test data";
    let aad = b"This is some public data that we want to authenticate";
    let wrong_aad = b"this is some public data that we want to authenticate";

    let keypair = generate_keypair(KeyVersion::V2);

    let encrypted_data = encrypt_asymmetric_with_aad(
        test_plaintext,
        &keypair.public_key,
        aad,
        CiphertextVersion::V3,
    )
    .unwrap();

    let encrypted_data_vec: Vec<u8> = encrypted_data.into();
    let encrypted_data = Ciphertext::try_from(encrypted_data_vec.as_slice()).unwrap();

    let decrypted_data = encrypted_data
        .decrypt_asymmetric_with_aad(&keypair.private_key, aad)
        .unwrap();
    assert_eq!(decrypted_data, test_plaintext);

    assert!(
        encrypted_data
            .decrypt_asymmetric_with_aad(&keypair.private_key, wrong_aad)
            .is_err()
    );
    assert!(
        encrypted_data
            .decrypt_asymmetric(&keypair.private_key)
            .is_err()
    );
}

#[test]
fn asymmetric_v3_wrong_key_or_tampering_fails() {
    use super::key::{KeyVersion, generate_keypair};

    let keypair = generate_keypair(KeyVersion::V2);
    let other = generate_keypair(KeyVersion::V2);

    let encrypted: Vec<u8> =
        encrypt_asymmetric(b"data", &keypair.public_key, CiphertextVersion::V3)
            .unwrap()
            .into();

    // ML-KEM implicit rejection: a wrong key yields a different AEAD key, so authentication fails.
    let ciphertext = Ciphertext::try_from(encrypted.as_slice()).unwrap();
    assert!(matches!(
        ciphertext.decrypt_asymmetric(&other.private_key),
        Err(Error::InvalidMac)
    ));

    // Flip a bit in the ML-KEM ciphertext, the nonce and the AEAD ciphertext.
    for offset in [8, 8 + 1120, encrypted.len() - 1] {
        let mut tampered = encrypted.clone();
        tampered[offset] ^= 1;
        let tampered = Ciphertext::try_from(tampered.as_slice()).unwrap();
        assert!(tampered.decrypt_asymmetric(&keypair.private_key).is_err());
    }
}

#[test]
fn asymmetric_v3_key_version_mismatch() {
    use super::key::{KeyVersion, generate_keypair};

    let v1 = generate_keypair(KeyVersion::V1);
    let v2 = generate_keypair(KeyVersion::V2);

    // Encrypting with the wrong key version.
    assert!(matches!(
        encrypt_asymmetric(b"data", &v1.public_key, CiphertextVersion::V3),
        Err(Error::InvalidDataType)
    ));
    assert!(matches!(
        encrypt_asymmetric(b"data", &v2.public_key, CiphertextVersion::V2),
        Err(Error::InvalidDataType)
    ));
    // `Latest` stays on V2, which requires a V1 key.
    assert!(matches!(
        encrypt_asymmetric(b"data", &v2.public_key, CiphertextVersion::Latest),
        Err(Error::InvalidDataType)
    ));

    // Decrypting with the wrong key version.
    let v2_ciphertext = encrypt_asymmetric(b"data", &v1.public_key, CiphertextVersion::V2).unwrap();
    let v3_ciphertext = encrypt_asymmetric(b"data", &v2.public_key, CiphertextVersion::V3).unwrap();
    assert!(matches!(
        v2_ciphertext.decrypt_asymmetric(&v2.private_key),
        Err(Error::InvalidDataType)
    ));
    assert!(matches!(
        v3_ciphertext.decrypt_asymmetric(&v1.private_key),
        Err(Error::InvalidDataType)
    ));
}

#[test]
fn symmetric_v3_rejected() {
    assert!(matches!(
        encrypt(b"data", b"key", CiphertextVersion::V3),
        Err(Error::UnknownVersion)
    ));
}

#[test]
fn v3_non_asymmetric_subtype_rejected() {
    use super::key::{KeyVersion, generate_keypair};

    let keypair = generate_keypair(KeyVersion::V2);
    let mut encrypted: Vec<u8> =
        encrypt_asymmetric(b"data", &keypair.public_key, CiphertextVersion::V3)
            .unwrap()
            .into();

    // Rewrite the subtype field (bytes 4..6) to Symmetric.
    encrypted[4..6].copy_from_slice(&u16::from(CiphertextSubtype::Symmetric).to_le_bytes());

    assert!(matches!(
        Ciphertext::try_from(encrypted.as_slice()),
        Err(Error::InvalidDataType)
    ));
}

#[test]
fn v3_truncated_rejected() {
    use super::key::{KeyVersion, generate_keypair};

    let keypair = generate_keypair(KeyVersion::V2);
    let encrypted: Vec<u8> =
        encrypt_asymmetric(b"data", &keypair.public_key, CiphertextVersion::V3)
            .unwrap()
            .into();

    for len in [8, 8 + 1120, 8 + 1120 + 24] {
        assert!(matches!(
            Ciphertext::try_from(&encrypted[..len]),
            Err(Error::InvalidLength)
        ));
    }
}

impl Ciphertext {
    /// Returns the version stored in the header, never `Latest`.
    pub fn version(&self) -> crate::CiphertextVersion {
        self.header.version
    }
}
