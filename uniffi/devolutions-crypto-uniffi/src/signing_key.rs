use std::sync::Arc;

use crate::DevolutionsCryptoError;
use crate::Result;
use crate::Signature;
use crate::SignatureVersion;
use crate::SigningKeyVersion;

#[derive(uniffi::Object)]
pub struct SigningKeyPair(devolutions_crypto::signing_key::SigningKeyPair);

#[uniffi::export]
impl SigningKeyPair {
    #[uniffi::constructor]
    pub fn new_from_bytes(data: Vec<u8>) -> Result<Arc<Self>> {
        let inner = data.as_slice().try_into()?;
        Ok(Arc::new(Self(inner)))
    }

    #[uniffi::constructor]
    pub fn from_bytes(data: Vec<u8>) -> Result<Arc<Self>> {
        let inner = data.as_slice().try_into()?;
        Ok(Arc::new(Self(inner)))
    }

    #[uniffi::constructor(default(version = None))]
    pub fn generate(version: Option<SigningKeyVersion>) -> Arc<Self> {
        let version = version.unwrap_or(SigningKeyVersion::Latest);
        Arc::new(devolutions_crypto::signing_key::generate_signing_keypair(version).into())
    }

    pub fn get_public_key(&self) -> Arc<SigningPublicKey> {
        Arc::new(SigningPublicKey(self.0.get_public_key()))
    }

    pub fn get_private_key(&self) -> Vec<u8> {
        self.0.clone().into()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone().into()
    }

    pub fn version(&self) -> SigningKeyVersion {
        self.0.version()
    }

    #[uniffi::method(default(version = None))]
    pub fn sign(&self, data: Vec<u8>, version: Option<SignatureVersion>) -> Arc<Signature> {
        let version = version.unwrap_or(SignatureVersion::Latest);
        Arc::new(Signature::from_core(devolutions_crypto::signature::sign(
            &data, &self.0, version,
        )))
    }
}

impl From<devolutions_crypto::signing_key::SigningKeyPair> for SigningKeyPair {
    fn from(value: devolutions_crypto::signing_key::SigningKeyPair) -> Self {
        Self(value)
    }
}

impl TryFrom<&[u8]> for SigningKeyPair {
    type Error = DevolutionsCryptoError;

    fn try_from(value: &[u8]) -> Result<Self> {
        Ok(Self(value.try_into()?))
    }
}

#[derive(uniffi::Object)]
pub struct SigningPublicKey(devolutions_crypto::signing_key::SigningPublicKey);

#[uniffi::export]
impl SigningPublicKey {
    #[uniffi::constructor]
    pub fn from_bytes(data: Vec<u8>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self(data.as_slice().try_into()?)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone().into()
    }

    pub fn version(&self) -> SigningKeyVersion {
        self.0.version()
    }
}

impl SigningPublicKey {
    pub(crate) fn inner(&self) -> &devolutions_crypto::signing_key::SigningPublicKey {
        &self.0
    }
}

#[uniffi::export(default(version = None))]
pub fn generate_signing_keypair(version: Option<SigningKeyVersion>) -> Arc<SigningKeyPair> {
    SigningKeyPair::generate(version)
}
