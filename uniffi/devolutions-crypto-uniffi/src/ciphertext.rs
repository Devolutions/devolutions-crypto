use std::sync::Arc;

use crate::CiphertextVersion;
use crate::Result;
use devolutions_crypto::key::SecretKey;

#[uniffi::export(default(version = None))]
pub fn encrypt(data: Vec<u8>, key: Vec<u8>, version: Option<CiphertextVersion>) -> Result<Vec<u8>> {
    let version = version.unwrap_or(CiphertextVersion::Latest);
    Ok(devolutions_crypto::ciphertext::encrypt(&data, &key, version)?.into())
}

#[uniffi::export(default(version = None))]
pub fn encrypt_with_aad(
    data: Vec<u8>,
    key: Vec<u8>,
    aad: Vec<u8>,
    version: Option<CiphertextVersion>,
) -> Result<Vec<u8>> {
    let version = version.unwrap_or(CiphertextVersion::Latest);
    Ok(devolutions_crypto::ciphertext::encrypt_with_aad(&data, &key, &aad, version)?.into())
}

#[uniffi::export]
pub fn decrypt(data: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>> {
    let data = devolutions_crypto::ciphertext::Ciphertext::try_from(data.as_slice())?;
    data.decrypt(&key)
}

#[uniffi::export]
fn decrypt_with_aad(data: Vec<u8>, key: Vec<u8>, aad: Vec<u8>) -> Result<Vec<u8>> {
    let data = devolutions_crypto::ciphertext::Ciphertext::try_from(data.as_slice())?;
    data.decrypt_with_aad(&key, &aad)
}

#[uniffi::export(default(version = None))]
pub fn encrypt_asymmetric(
    data: Vec<u8>,
    key: Vec<u8>,
    version: Option<CiphertextVersion>,
) -> Result<Vec<u8>> {
    let version = version.unwrap_or(CiphertextVersion::Latest);
    let key = key.as_slice().try_into()?;
    Ok(devolutions_crypto::ciphertext::encrypt_asymmetric(&data, &key, version)?.into())
}

#[uniffi::export(default(version = None))]
pub fn encrypt_asymmetric_with_aad(
    data: Vec<u8>,
    key: Vec<u8>,
    aad: Vec<u8>,
    version: Option<CiphertextVersion>,
) -> Result<Vec<u8>> {
    let version = version.unwrap_or(CiphertextVersion::Latest);
    let key = key.as_slice().try_into()?;
    Ok(
        devolutions_crypto::ciphertext::encrypt_asymmetric_with_aad(&data, &key, &aad, version)?
            .into(),
    )
}

#[uniffi::export]
pub fn decrypt_asymmetric(data: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>> {
    let key = key.as_slice().try_into()?;
    let data = devolutions_crypto::ciphertext::Ciphertext::try_from(data.as_slice())?;
    data.decrypt_asymmetric(&key)
}

#[uniffi::export]
fn decrypt_asymmetric_with_aad(data: Vec<u8>, key: Vec<u8>, aad: Vec<u8>) -> Result<Vec<u8>> {
    let key = key.as_slice().try_into()?;
    let data = devolutions_crypto::ciphertext::Ciphertext::try_from(data.as_slice())?;
    data.decrypt_asymmetric_with_aad(&key, &aad)
}

#[uniffi::export(default(version = None))]
pub fn encrypt_with_secret_key(
    data: Vec<u8>,
    key: Vec<u8>,
    version: Option<CiphertextVersion>,
) -> Result<Vec<u8>> {
    let version = version.unwrap_or(CiphertextVersion::Latest);
    let key = SecretKey::try_from(key.as_slice())?;
    Ok(devolutions_crypto::ciphertext::encrypt_with_secret_key(&data, &key, version)?.into())
}

#[uniffi::export(default(version = None))]
pub fn encrypt_with_secret_key_and_aad(
    data: Vec<u8>,
    key: Vec<u8>,
    aad: Vec<u8>,
    version: Option<CiphertextVersion>,
) -> Result<Vec<u8>> {
    let version = version.unwrap_or(CiphertextVersion::Latest);
    let key = SecretKey::try_from(key.as_slice())?;
    Ok(
        devolutions_crypto::ciphertext::encrypt_with_secret_key_and_aad(
            &data, &key, &aad, version,
        )?
        .into(),
    )
}

#[uniffi::export]
pub fn decrypt_with_secret_key(data: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>> {
    let key = SecretKey::try_from(key.as_slice())?;
    let data = devolutions_crypto::ciphertext::Ciphertext::try_from(data.as_slice())?;
    data.decrypt_with_secret_key(&key)
}

#[uniffi::export]
pub fn decrypt_with_secret_key_and_aad(
    data: Vec<u8>,
    key: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Vec<u8>> {
    let key = SecretKey::try_from(key.as_slice())?;
    let data = devolutions_crypto::ciphertext::Ciphertext::try_from(data.as_slice())?;
    data.decrypt_with_secret_key_and_aad(&key, &aad)
}

#[derive(uniffi::Object)]
pub struct Ciphertext(devolutions_crypto::ciphertext::Ciphertext);

#[uniffi::export]
impl Ciphertext {
    #[uniffi::constructor]
    pub fn from_bytes(data: Vec<u8>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self(data.as_slice().try_into()?)))
    }

    #[uniffi::constructor(default(aad = None, version = None))]
    pub fn encrypt(
        data: Vec<u8>,
        key: Vec<u8>,
        aad: Option<Vec<u8>>,
        version: Option<CiphertextVersion>,
    ) -> Result<Arc<Self>> {
        let version = version.unwrap_or(CiphertextVersion::Latest);
        Ok(Arc::new(Self(
            devolutions_crypto::ciphertext::encrypt_with_aad(
                &data,
                &key,
                &aad.unwrap_or_default(),
                version,
            )?,
        )))
    }

    #[uniffi::constructor(default(aad = None, version = None))]
    pub fn encrypt_with_secret_key(
        data: Vec<u8>,
        key: &Arc<crate::SecretKey>,
        aad: Option<Vec<u8>>,
        version: Option<CiphertextVersion>,
    ) -> Result<Arc<Self>> {
        let version = version.unwrap_or(CiphertextVersion::Latest);
        Ok(Arc::new(Self(
            devolutions_crypto::ciphertext::encrypt_with_secret_key_and_aad(
                &data,
                key.inner(),
                &aad.unwrap_or_default(),
                version,
            )?,
        )))
    }

    #[uniffi::constructor(default(aad = None, version = None))]
    pub fn encrypt_asymmetric(
        data: Vec<u8>,
        key: &Arc<crate::PublicKey>,
        aad: Option<Vec<u8>>,
        version: Option<CiphertextVersion>,
    ) -> Result<Arc<Self>> {
        let version = version.unwrap_or(CiphertextVersion::Latest);
        Ok(Arc::new(Self(
            devolutions_crypto::ciphertext::encrypt_asymmetric_with_aad(
                &data,
                key.inner(),
                &aad.unwrap_or_default(),
                version,
            )?,
        )))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone().into()
    }

    pub fn version(&self) -> CiphertextVersion {
        self.0.version()
    }

    #[uniffi::method(default(aad = None))]
    pub fn decrypt(&self, key: Vec<u8>, aad: Option<Vec<u8>>) -> Result<Vec<u8>> {
        self.0.decrypt_with_aad(&key, &aad.unwrap_or_default())
    }

    #[uniffi::method(default(aad = None))]
    pub fn decrypt_with_secret_key(
        &self,
        key: &Arc<crate::SecretKey>,
        aad: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        self.0
            .decrypt_with_secret_key_and_aad(key.inner(), &aad.unwrap_or_default())
    }

    #[uniffi::method(default(aad = None))]
    pub fn decrypt_asymmetric(
        &self,
        key: &Arc<crate::PrivateKey>,
        aad: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        self.0
            .decrypt_asymmetric_with_aad(key.inner(), &aad.unwrap_or_default())
    }
}
