use std::sync::Arc;

use crate::KeyEncapsulationVersion;
use crate::KeyVersion;
use crate::Result;
use crate::{EncapsulatedKey, EncapsulationResult};

#[derive(uniffi::Object)]
pub struct KeyPair(devolutions_crypto::key::KeyPair);

#[uniffi::export]
impl KeyPair {
    #[uniffi::constructor(default(version = None))]
    pub fn generate(version: Option<KeyVersion>) -> Arc<Self> {
        let version = version.unwrap_or(KeyVersion::Latest);
        Arc::new(Self(devolutions_crypto::key::generate_keypair(version)))
    }

    pub fn get_public_key(&self) -> Arc<PublicKey> {
        Arc::new(PublicKey(self.0.public_key.clone()))
    }

    pub fn get_private_key(&self) -> Arc<PrivateKey> {
        Arc::new(PrivateKey(self.0.private_key.clone()))
    }

    pub fn version(&self) -> KeyVersion {
        self.0.version()
    }
}

#[derive(uniffi::Object)]
pub struct PublicKey(devolutions_crypto::key::PublicKey);

#[uniffi::export]
impl PublicKey {
    #[uniffi::constructor]
    pub fn from_bytes(data: Vec<u8>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self(data.as_slice().try_into()?)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone().into()
    }

    pub fn version(&self) -> KeyVersion {
        self.0.version()
    }

    #[uniffi::method(default(version = None))]
    pub fn encapsulate(
        &self,
        version: Option<KeyEncapsulationVersion>,
    ) -> Result<Arc<EncapsulationResult>> {
        let version = version.unwrap_or(KeyEncapsulationVersion::Latest);
        let (encapsulated_key, secret_key) =
            devolutions_crypto::key_encapsulation::encapsulate(&self.0, version)?;
        Ok(Arc::new(EncapsulationResult::new(
            encapsulated_key,
            SecretKey(secret_key),
        )))
    }
}

impl PublicKey {
    pub(crate) fn inner(&self) -> &devolutions_crypto::key::PublicKey {
        &self.0
    }
}

#[derive(uniffi::Object)]
pub struct PrivateKey(devolutions_crypto::key::PrivateKey);

#[uniffi::export]
impl PrivateKey {
    #[uniffi::constructor]
    pub fn from_bytes(data: Vec<u8>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self(data.as_slice().try_into()?)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone().into()
    }

    pub fn version(&self) -> KeyVersion {
        self.0.version()
    }

    pub fn mix_key_exchange(&self, public_key: &Arc<PublicKey>) -> Result<Vec<u8>> {
        devolutions_crypto::key::mix_key_exchange(&self.0, public_key.inner())
    }

    pub fn decapsulate(&self, encapsulated_key: &Arc<EncapsulatedKey>) -> Result<Arc<SecretKey>> {
        let secret_key =
            devolutions_crypto::key_encapsulation::decapsulate(&self.0, encapsulated_key.inner())?;
        Ok(Arc::new(SecretKey(secret_key)))
    }
}

impl PrivateKey {
    pub(crate) fn inner(&self) -> &devolutions_crypto::key::PrivateKey {
        &self.0
    }
}

#[derive(uniffi::Object)]
pub struct SecretKey(pub(crate) devolutions_crypto::key::SecretKey);

#[uniffi::export]
impl SecretKey {
    #[uniffi::constructor]
    pub fn from_bytes(data: Vec<u8>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self(data.as_slice().try_into()?)))
    }

    #[uniffi::constructor(default(version = None))]
    pub fn generate(version: Option<KeyVersion>) -> Arc<Self> {
        let version = version.unwrap_or(KeyVersion::Latest);
        Arc::new(Self(devolutions_crypto::key::generate_secret_key(version)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone().into()
    }

    pub fn version(&self) -> KeyVersion {
        self.0.version()
    }
}

impl SecretKey {
    pub(crate) fn inner(&self) -> &devolutions_crypto::key::SecretKey {
        &self.0
    }
}

#[uniffi::export(default(version = None))]
pub fn generate_keypair(version: Option<KeyVersion>) -> Arc<KeyPair> {
    KeyPair::generate(version)
}

#[uniffi::export(default(version = None))]
pub fn generate_secret_key(version: Option<KeyVersion>) -> Vec<u8> {
    let version = version.unwrap_or(KeyVersion::Latest);
    devolutions_crypto::key::generate_secret_key(version).into()
}

#[uniffi::export]
pub fn mix_key_exchange(private_key: Vec<u8>, public_key: Vec<u8>) -> Result<Vec<u8>> {
    let private_key = private_key.as_slice().try_into()?;
    let public_key = public_key.as_slice().try_into()?;

    devolutions_crypto::key::mix_key_exchange(&private_key, &public_key)
}
