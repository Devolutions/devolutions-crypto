use std::sync::Arc;

use crate::KeyEncapsulationVersion;
use crate::Result;
use crate::SecretKey;
use devolutions_crypto::key_encapsulation::EncapsulatedKey as CoreEncapsulatedKey;

/// The result of an encapsulation: the blob to send to the recipient and the shared secret key.
#[derive(uniffi::Object)]
pub struct EncapsulationResult {
    encapsulated_key: Arc<EncapsulatedKey>,
    secret_key: Arc<SecretKey>,
}

impl EncapsulationResult {
    pub(crate) fn new(encapsulated_key: CoreEncapsulatedKey, secret_key: SecretKey) -> Self {
        Self {
            encapsulated_key: Arc::new(EncapsulatedKey(encapsulated_key)),
            secret_key: Arc::new(secret_key),
        }
    }
}

#[uniffi::export]
impl EncapsulationResult {
    pub fn get_encapsulated_key(&self) -> Arc<EncapsulatedKey> {
        self.encapsulated_key.clone()
    }

    pub fn get_secret_key(&self) -> Arc<SecretKey> {
        self.secret_key.clone()
    }
}

#[derive(uniffi::Object)]
pub struct EncapsulatedKey(CoreEncapsulatedKey);

#[uniffi::export]
impl EncapsulatedKey {
    #[uniffi::constructor]
    pub fn from_bytes(data: Vec<u8>) -> Result<Arc<Self>> {
        Ok(Arc::new(Self(CoreEncapsulatedKey::try_from(
            data.as_slice(),
        )?)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone().into()
    }

    pub fn version(&self) -> KeyEncapsulationVersion {
        self.0.version()
    }
}

impl EncapsulatedKey {
    pub(crate) fn inner(&self) -> &CoreEncapsulatedKey {
        &self.0
    }
}

/// Encapsulates a fresh shared secret to a version 2 (X-Wing) public key.
#[uniffi::export(default(version = None))]
pub fn encapsulate(
    public_key: Vec<u8>,
    version: Option<KeyEncapsulationVersion>,
) -> Result<Arc<EncapsulationResult>> {
    let version = version.unwrap_or(KeyEncapsulationVersion::Latest);
    let public_key = public_key.as_slice().try_into()?;
    let (encapsulated_key, secret_key) =
        devolutions_crypto::key_encapsulation::encapsulate(&public_key, version)?;

    Ok(Arc::new(EncapsulationResult::new(
        encapsulated_key,
        SecretKey(secret_key),
    )))
}

/// Recovers the shared secret key from an encapsulated key using a version 2 (X-Wing) private key.
/// A wrong private key does not fail: it yields a different secret.
#[uniffi::export]
pub fn decapsulate(private_key: Vec<u8>, encapsulated_key: Vec<u8>) -> Result<Vec<u8>> {
    let private_key = private_key.as_slice().try_into()?;
    let encapsulated_key = CoreEncapsulatedKey::try_from(encapsulated_key.as_slice())?;
    let secret_key: devolutions_crypto::key::SecretKey =
        devolutions_crypto::key_encapsulation::decapsulate(&private_key, &encapsulated_key)?;

    Ok(secret_key.into())
}
