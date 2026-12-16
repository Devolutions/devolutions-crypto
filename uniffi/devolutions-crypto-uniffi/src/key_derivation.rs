use std::sync::Arc;

use crate::{Argon2Parameters, KeyDerivationVersion, Result};

#[derive(uniffi::Record)]
pub struct KeyDerivationResult {
    pub secret_key: Vec<u8>,
    pub parameters: Vec<u8>,
}

#[uniffi::export(default(iterations = 600000))]
pub fn derive_secret_key_pbkdf2(key: Vec<u8>, iterations: u32) -> Result<KeyDerivationResult> {
    let (sk, params) =
        devolutions_crypto::key_derivation::Pbkdf2::with_params(iterations).derive(&key)?;
    Ok(KeyDerivationResult {
        secret_key: sk.into(),
        parameters: params.into(),
    })
}

#[uniffi::export(default(iterations = 600000))]
pub fn derive_secret_key_pbkdf2_with_salt(
    key: Vec<u8>,
    salt: Vec<u8>,
    iterations: u32,
) -> Result<KeyDerivationResult> {
    let (sk, params) = devolutions_crypto::key_derivation::Pbkdf2::with_params(iterations)
        .derive_with_salt(&key, &salt)?;
    Ok(KeyDerivationResult {
        secret_key: sk.into(),
        parameters: params.into(),
    })
}

#[uniffi::export]
pub fn derive_secret_key_argon2(
    key: Vec<u8>,
    parameters: &Arc<Argon2Parameters>,
) -> Result<KeyDerivationResult> {
    let (sk, params) =
        devolutions_crypto::key_derivation::Argon2::with_params(parameters.inner.clone())
            .derive(&key)?;
    Ok(KeyDerivationResult {
        secret_key: sk.into(),
        parameters: params.into(),
    })
}

#[uniffi::export]
pub fn get_argon2_derivation_parameters(parameters: &Arc<Argon2Parameters>) -> Vec<u8> {
    devolutions_crypto::key_derivation::Argon2::with_params(parameters.inner.clone())
        .parameters()
        .into()
}

#[uniffi::export(default(iterations = 600000))]
pub fn get_pbkdf2_derivation_parameters(iterations: u32) -> Result<Vec<u8>> {
    Ok(
        devolutions_crypto::key_derivation::Pbkdf2::with_params(iterations)
            .parameters()?
            .into(),
    )
}

#[derive(uniffi::Object)]
pub struct DerivationParameters(devolutions_crypto::key_derivation::DerivationParameters);

#[uniffi::export]
impl DerivationParameters {
    #[uniffi::constructor]
    pub fn from_bytes(data: Vec<u8>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self(data.as_slice().try_into()?)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone().into()
    }

    pub fn version(&self) -> KeyDerivationVersion {
        self.0.version()
    }

    pub fn derive(&self, password: Vec<u8>) -> Result<Arc<crate::SecretKey>> {
        Ok(Arc::new(crate::SecretKey(self.0.derive(&password)?)))
    }
}

impl DerivationParameters {
    pub(crate) fn inner(&self) -> &devolutions_crypto::key_derivation::DerivationParameters {
        &self.0
    }
}
