use std::sync::Arc;

use crate::PasswordHashVersion;
use crate::Result;

#[uniffi::export(default(version = None))]
pub fn hash_password(password: Vec<u8>, version: Option<PasswordHashVersion>) -> Result<Vec<u8>> {
    let version = version.unwrap_or(PasswordHashVersion::Latest);
    Ok(devolutions_crypto::password_hash::hash_password(&password, version)?.into())
}

#[uniffi::export]
pub fn hash_password_with_params(password: Vec<u8>, params: Vec<u8>) -> Result<Vec<u8>> {
    let dp = devolutions_crypto::key_derivation::DerivationParameters::try_from(params.as_slice())?;
    Ok(devolutions_crypto::password_hash::hash_password_with_parameters(&password, dp)?.into())
}

#[uniffi::export]
pub fn verify_password(password: Vec<u8>, hash: Vec<u8>) -> Result<bool> {
    let hash: devolutions_crypto::password_hash::PasswordHash = hash.as_slice().try_into()?;
    Ok(hash.verify_password(&password))
}

#[derive(uniffi::Object)]
pub struct PasswordHash(devolutions_crypto::password_hash::PasswordHash);

#[uniffi::export]
impl PasswordHash {
    #[uniffi::constructor]
    pub fn from_bytes(data: Vec<u8>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self(data.as_slice().try_into()?)))
    }

    #[uniffi::constructor(default(version = None))]
    pub fn hash(password: Vec<u8>, version: Option<PasswordHashVersion>) -> Result<Arc<Self>> {
        let version = version.unwrap_or(PasswordHashVersion::Latest);
        Ok(Arc::new(Self(
            devolutions_crypto::password_hash::hash_password(&password, version)?,
        )))
    }

    #[uniffi::constructor]
    pub fn hash_with_parameters(
        password: Vec<u8>,
        parameters: &Arc<crate::DerivationParameters>,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(Self(
            devolutions_crypto::password_hash::hash_password_with_parameters(
                &password,
                parameters.inner().clone(),
            )?,
        )))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone().into()
    }

    pub fn version(&self) -> PasswordHashVersion {
        self.0.version()
    }

    pub fn verify(&self, password: Vec<u8>) -> bool {
        self.0.verify_password(&password)
    }
}
