use std::sync::Arc;

use crate::{CiphertextVersion, KdfEncryptedDataVersion, KeyDerivationVersion, Result};
use devolutions_crypto::derive_encrypt::KdfEncryptedData as CoreKdfEncryptedData;
use devolutions_crypto::{Argon2, Pbkdf2};

#[uniffi::export(default(kdf_version = None, ct_version = None))]
pub fn derive_encrypt_with_password(
    data: Vec<u8>,
    password: Vec<u8>,
    kdf_version: Option<KeyDerivationVersion>,
    ct_version: Option<CiphertextVersion>,
) -> Result<Vec<u8>> {
    let kdf_version = kdf_version.unwrap_or(KeyDerivationVersion::Latest);
    let ct_version = ct_version.unwrap_or(CiphertextVersion::Latest);
    let params = match kdf_version {
        KeyDerivationVersion::Latest | KeyDerivationVersion::V2 => Argon2::new().parameters(),
        KeyDerivationVersion::V1 => Pbkdf2::new()
            .parameters()
            .expect("default PKBDF2 parameters shouldn't fail"),
    };
    Ok(devolutions_crypto::derive_encrypt::encrypt_with_password(
        &data, &password, params, ct_version,
    )?
    .into())
}

#[uniffi::export(default(kdf_version = None, ct_version = None))]
pub fn derive_encrypt_with_password_and_aad(
    data: Vec<u8>,
    password: Vec<u8>,
    aad: Vec<u8>,
    kdf_version: Option<KeyDerivationVersion>,
    ct_version: Option<CiphertextVersion>,
) -> Result<Vec<u8>> {
    let kdf_version = kdf_version.unwrap_or(KeyDerivationVersion::Latest);
    let ct_version = ct_version.unwrap_or(CiphertextVersion::Latest);
    let params = match kdf_version {
        KeyDerivationVersion::Latest | KeyDerivationVersion::V2 => Argon2::new().parameters(),
        KeyDerivationVersion::V1 => Pbkdf2::new()
            .parameters()
            .expect("default PKBDF2 parameters shouldn't fail"),
    };

    Ok(
        devolutions_crypto::derive_encrypt::encrypt_with_password_and_aad(
            &data, &password, &aad, params, ct_version,
        )?
        .into(),
    )
}

#[uniffi::export]
pub fn derive_decrypt_with_password(data: Vec<u8>, password: Vec<u8>) -> Result<Vec<u8>> {
    CoreKdfEncryptedData::try_from(data.as_slice())?.decrypt_with_password(&password)
}

#[uniffi::export]
pub fn derive_decrypt_with_password_and_aad(
    data: Vec<u8>,
    password: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Vec<u8>> {
    CoreKdfEncryptedData::try_from(data.as_slice())?.decrypt_with_password_and_aad(&password, &aad)
}

#[derive(uniffi::Object)]
pub struct KdfEncryptedData(CoreKdfEncryptedData);

#[uniffi::export]
impl KdfEncryptedData {
    #[uniffi::constructor]
    pub fn from_bytes(data: Vec<u8>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self(CoreKdfEncryptedData::try_from(
            data.as_slice(),
        )?)))
    }

    #[uniffi::constructor(default(aad = None, version = None))]
    pub fn encrypt(
        data: Vec<u8>,
        password: Vec<u8>,
        parameters: &Arc<crate::DerivationParameters>,
        aad: Option<Vec<u8>>,
        version: Option<CiphertextVersion>,
    ) -> Result<Arc<Self>> {
        let version = version.unwrap_or(CiphertextVersion::Latest);
        Ok(Arc::new(Self(
            devolutions_crypto::derive_encrypt::encrypt_with_password_and_aad(
                &data,
                &password,
                &aad.unwrap_or_default(),
                parameters.inner().clone(),
                version,
            )?,
        )))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone().into()
    }

    pub fn version(&self) -> KdfEncryptedDataVersion {
        self.0.version()
    }

    #[uniffi::method(default(aad = None))]
    pub fn decrypt(&self, password: Vec<u8>, aad: Option<Vec<u8>>) -> Result<Vec<u8>> {
        self.0
            .decrypt_with_password_and_aad(&password, &aad.unwrap_or_default())
    }
}
