use std::convert::{TryFrom as _, TryInto as _};

use js_sys::Array;
use wasm_bindgen::prelude::*;

use super::Argon2Parameters;
use super::DEFAULT_PBKDF2_ITERATIONS;
use super::DataType;
use super::derive_encrypt;
use super::key_derivation::{Argon2, DerivationParameters, Pbkdf2};
use super::utils;
use super::{KdfEncryptedData, KdfEncryptedDataVersion, KeyDerivationVersion};
use super::{
    ciphertext,
    ciphertext::{Ciphertext, CiphertextVersion},
};
use super::{
    key,
    key::{KeyVersion, PrivateKey, PublicKey, SecretKey},
};
use super::{
    key_encapsulation,
    key_encapsulation::{EncapsulatedKey, KeyEncapsulationVersion},
};
use super::{
    password_hash,
    password_hash::{PasswordHash, PasswordHashVersion},
};
use super::{
    secret_sharing,
    secret_sharing::{SecretSharingVersion, Share},
};
use super::{
    signature,
    signature::{Signature, SignatureVersion},
};
use super::{
    signing_key,
    signing_key::{SigningKeyPair, SigningKeyVersion, SigningPublicKey},
};

#[wasm_bindgen(inspectable)]
#[derive(Clone)]
pub struct KeyDerivationResult {
    secret_key: SecretKey,
    parameters: DerivationParameters,
}

#[wasm_bindgen]
impl KeyDerivationResult {
    #[wasm_bindgen(getter, js_name = "secretKey")]
    pub fn secret_key(&self) -> SecretKey {
        self.secret_key.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn parameters(&self) -> DerivationParameters {
        self.parameters.clone()
    }
}

#[wasm_bindgen]
impl DerivationParameters {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<DerivationParameters, JsValue> {
        Ok(Self::try_from(buffer)?)
    }
}

#[wasm_bindgen(inspectable)]
#[derive(Clone)]
// Local KeyPair have private fields with getters instead of public field, for wasm_bindgen
pub struct KeyPair {
    private_key: PrivateKey,
    public_key: PublicKey,
}

#[wasm_bindgen]
impl KeyPair {
    #[wasm_bindgen(getter)]
    pub fn private(&self) -> PrivateKey {
        self.private_key.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn public(&self) -> PublicKey {
        self.public_key.clone()
    }
}

impl From<key::KeyPair> for KeyPair {
    fn from(keypair: key::KeyPair) -> Self {
        Self {
            private_key: keypair.private_key,
            public_key: keypair.public_key,
        }
    }
}

impl From<KeyPair> for key::KeyPair {
    fn from(keypair: KeyPair) -> Self {
        Self {
            private_key: keypair.private_key,
            public_key: keypair.public_key,
        }
    }
}

#[wasm_bindgen]
impl Argon2Parameters {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<Argon2Parameters, JsValue> {
        Ok(Self::try_from(buffer)?)
    }
}

#[wasm_bindgen]
impl PublicKey {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<PublicKey, JsValue> {
        Ok(PublicKey::try_from(buffer)?)
    }
}

#[wasm_bindgen]
impl PrivateKey {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<PrivateKey, JsValue> {
        Ok(PrivateKey::try_from(buffer)?)
    }
}

#[wasm_bindgen]
impl SigningPublicKey {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<SigningPublicKey, JsValue> {
        Ok(SigningPublicKey::try_from(buffer)?)
    }
}

#[wasm_bindgen]
impl SigningKeyPair {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(getter)]
    pub fn public(&self) -> SigningPublicKey {
        self.get_public_key()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<SigningKeyPair, JsValue> {
        Ok(SigningKeyPair::try_from(buffer)?)
    }
}

#[wasm_bindgen]
pub fn encrypt(
    data: &[u8],
    key: &[u8],
    aad: Option<Vec<u8>>,
    version: Option<CiphertextVersion>,
) -> Result<Vec<u8>, JsValue> {
    Ok(ciphertext::encrypt_with_aad(
        data,
        key,
        &aad.unwrap_or_default(),
        version.unwrap_or(CiphertextVersion::Latest),
    )?
    .into())
}

#[wasm_bindgen(js_name = "encryptAsymmetric")]
pub fn encrypt_asymmetric(
    data: &[u8],
    public_key: PublicKey,
    aad: Option<Vec<u8>>,
    version: Option<CiphertextVersion>,
) -> Result<Vec<u8>, JsValue> {
    Ok(ciphertext::encrypt_asymmetric_with_aad(
        data,
        &public_key,
        &aad.unwrap_or_default(),
        version.unwrap_or(CiphertextVersion::Latest),
    )?
    .into())
}

#[wasm_bindgen]
pub fn decrypt(data: &[u8], key: &[u8], aad: Option<Vec<u8>>) -> Result<Vec<u8>, JsValue> {
    let data_blob = Ciphertext::try_from(data)?;
    Ok(data_blob.decrypt_with_aad(key, &aad.unwrap_or_default())?)
}

#[wasm_bindgen(js_name = "decryptAsymmetric")]
pub fn js_decrypt_asymmetric(
    data: &[u8],
    private_key: PrivateKey,
    aad: Option<Vec<u8>>,
) -> Result<Vec<u8>, JsValue> {
    let data_blob = Ciphertext::try_from(data)?;
    Ok(data_blob.decrypt_asymmetric_with_aad(&private_key, &aad.unwrap_or_default())?)
}

#[wasm_bindgen(js_name = "hashPassword")]
pub fn hash_password(
    password: &[u8],
    version: Option<PasswordHashVersion>,
) -> Result<Vec<u8>, JsValue> {
    Ok(
        password_hash::hash_password(password, version.unwrap_or(PasswordHashVersion::Latest))?
            .into(),
    )
}

#[wasm_bindgen(js_name = "hashPasswordWithParams")]
pub fn hash_password_with_params(password: &[u8], params: &[u8]) -> Result<Vec<u8>, JsValue> {
    let params = DerivationParameters::try_from(params)?;
    Ok(password_hash::hash_password_with_parameters(password, params)?.into())
}

#[wasm_bindgen(js_name = "verifyPassword")]
pub fn verify_password(password: &[u8], hash: &[u8]) -> Result<bool, JsValue> {
    let password_hash = PasswordHash::try_from(hash)?;
    Ok(password_hash.verify_password(password))
}

#[wasm_bindgen(js_name = "generateKeyPair")]
pub fn generate_keypair(version: Option<KeyVersion>) -> KeyPair {
    key::generate_keypair(version.unwrap_or(KeyVersion::Latest)).into()
}

#[wasm_bindgen]
impl SecretKey {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<SecretKey, JsValue> {
        Ok(SecretKey::try_from(buffer)?)
    }
}

#[wasm_bindgen(js_name = "generateSecretKey")]
pub fn generate_secret_key(version: Option<KeyVersion>) -> SecretKey {
    key::generate_secret_key(version.unwrap_or(KeyVersion::Latest))
}

#[wasm_bindgen(js_name = "encryptWithSecretKey")]
pub fn encrypt_with_secret_key(
    data: &[u8],
    key: &SecretKey,
    aad: Option<Vec<u8>>,
    version: Option<CiphertextVersion>,
) -> Result<Vec<u8>, JsValue> {
    Ok(ciphertext::encrypt_with_aad(
        data,
        key.as_bytes(),
        &aad.unwrap_or_default(),
        version.unwrap_or(CiphertextVersion::Latest),
    )?
    .into())
}

#[wasm_bindgen(js_name = "decryptWithSecretKey")]
pub fn js_decrypt_with_secret_key(
    data: &[u8],
    key: &SecretKey,
    aad: Option<Vec<u8>>,
) -> Result<Vec<u8>, JsValue> {
    let data_blob = Ciphertext::try_from(data)?;
    Ok(data_blob.decrypt_with_aad(key.as_bytes(), &aad.unwrap_or_default())?)
}

#[wasm_bindgen(js_name = "generateSigningKeyPair")]
pub fn generate_signing_keypair(version: Option<SigningKeyVersion>) -> SigningKeyPair {
    signing_key::generate_signing_keypair(version.unwrap_or(SigningKeyVersion::Latest))
}

#[wasm_bindgen(inspectable)]
#[derive(Clone)]
pub struct EncapsulationResult {
    encapsulated_key: Vec<u8>,
    secret_key: SecretKey,
}

#[wasm_bindgen]
impl EncapsulationResult {
    #[wasm_bindgen(getter, js_name = "encapsulatedKey")]
    pub fn encapsulated_key(&self) -> Vec<u8> {
        self.encapsulated_key.clone()
    }

    #[wasm_bindgen(getter, js_name = "secretKey")]
    pub fn secret_key(&self) -> SecretKey {
        self.secret_key.clone()
    }
}

/// Encapsulates a fresh shared secret to a version 2 (X-Wing) public key.
#[wasm_bindgen]
pub fn encapsulate(
    public_key: &PublicKey,
    version: Option<KeyEncapsulationVersion>,
) -> Result<EncapsulationResult, JsValue> {
    let (encapsulated_key, secret_key) = key_encapsulation::encapsulate(
        public_key,
        version.unwrap_or(KeyEncapsulationVersion::Latest),
    )?;

    Ok(EncapsulationResult {
        encapsulated_key: encapsulated_key.into(),
        secret_key,
    })
}

/// Recovers the shared secret from an encapsulated key using a version 2 (X-Wing) private key.
/// A wrong private key does not fail: it yields a different secret.
#[wasm_bindgen]
pub fn decapsulate(
    private_key: &PrivateKey,
    encapsulated_key: &[u8],
) -> Result<SecretKey, JsValue> {
    let encapsulated_key = EncapsulatedKey::try_from(encapsulated_key)?;
    Ok(key_encapsulation::decapsulate(
        private_key,
        &encapsulated_key,
    )?)
}

#[wasm_bindgen(js_name = "mixKeyExchange")]
pub fn mix_key_exchange(
    private_key: &PrivateKey,
    public_key: &PublicKey,
) -> Result<Vec<u8>, JsValue> {
    Ok(key::mix_key_exchange(private_key, public_key)?)
}

#[wasm_bindgen]
pub fn sign(data: &[u8], keypair: &SigningKeyPair, version: Option<SignatureVersion>) -> Vec<u8> {
    signature::sign(data, keypair, version.unwrap_or(SignatureVersion::Latest)).into()
}

#[wasm_bindgen(js_name = "verifySignature")]
pub fn verify_signature(
    data: &[u8],
    public_key: &SigningPublicKey,
    signature: &[u8],
) -> Result<bool, JsValue> {
    let signature: Signature = signature.try_into()?;

    Ok(signature.verify(data, public_key))
}

#[wasm_bindgen(typescript_custom_section)]
const TS_OVERRIDE_GENERATE_SHARED_KEY: &str = r#"/**
* @param {number} n_shares 
* @param {number} threshold 
* @param {number | undefined} length 
* @returns {Uint8Array[]} 
*/
export function generateSharedKey(n_shares: number, threshold: number, length?: number): Uint8Array[];"#;

#[wasm_bindgen(js_name = "generateSharedKey", skip_typescript)]
pub fn generate_shared_key(
    n_shares: u8,
    threshold: u8,
    length: Option<usize>,
    version: Option<SecretSharingVersion>,
) -> Result<Array, JsValue> {
    secret_sharing::generate_shared_key(
        n_shares,
        threshold,
        length.unwrap_or(32),
        version.unwrap_or(SecretSharingVersion::Latest),
    )?
    .into_iter()
    .map(
        |x| match serde_wasm_bindgen::to_value(&Into::<Vec<u8>>::into(x)) {
            Ok(s) => Ok(s),
            Err(e) => {
                let error = js_sys::Error::new(&format!("{}", e));
                error.set_name("SerializationError");
                Err(error.into())
            }
        },
    )
    .collect()
}

#[wasm_bindgen(typescript_custom_section)]
const TS_OVERRIDE_JOIN_SHARES: &str = r#"/**
* @param {Uint8Array[]} shares 
* @returns {Uint8Array} 
*/
export function joinShares(shares: Uint8Array[]): Uint8Array;"#;

#[wasm_bindgen(js_name = "joinShares", skip_typescript)]
pub fn join_shares(shares: Array) -> Result<Vec<u8>, JsValue> {
    let shares: Vec<Vec<u8>> = match serde_wasm_bindgen::from_value(JsValue::from(shares)) {
        Ok(s) => s,
        Err(e) => {
            let error = js_sys::Error::new(&format!("{}", e));
            error.set_name("DeserializationError");
            return Err(error.into());
        }
    };

    let shares: Result<Vec<_>, _> = shares
        .iter()
        .map(|x| Share::try_from(x.as_slice()))
        .collect();
    Ok(secret_sharing::join_shares(&shares?)?)
}

#[wasm_bindgen(js_name = "generateKey")]
pub fn generate_key(length: Option<usize>) -> Result<Vec<u8>, JsValue> {
    Ok(utils::generate_key(length.unwrap_or(32))?)
}

#[wasm_bindgen(js_name = "deriveKeyPbkdf2")]
pub fn derive_key_pbkdf2(
    key: &[u8],
    salt: Option<Vec<u8>>,
    iterations: Option<u32>,
    length: Option<usize>,
) -> Vec<u8> {
    let salt = salt.unwrap_or_else(|| vec![0u8; 0]);
    let iterations = iterations.unwrap_or(DEFAULT_PBKDF2_ITERATIONS);
    let length = length.unwrap_or(32);

    utils::derive_key_pbkdf2(key, &salt, iterations, length)
}

#[wasm_bindgen(js_name = "deriveKeyArgon2")]
pub fn derive_key_argon2(key: &[u8], parameters: &Argon2Parameters) -> Result<Vec<u8>, JsValue> {
    Ok(utils::derive_key_argon2(key, parameters)?)
}

#[wasm_bindgen(js_name = "deriveSecretKeyPbkdf2")]
pub fn derive_secret_key_pbkdf2(
    password: &[u8],
    iterations: Option<u32>,
) -> Result<KeyDerivationResult, JsValue> {
    let (secret_key, parameters) =
        Pbkdf2::with_params(iterations.unwrap_or(DEFAULT_PBKDF2_ITERATIONS)).derive(password)?;
    Ok(KeyDerivationResult {
        secret_key,
        parameters,
    })
}

#[wasm_bindgen(js_name = "deriveSecretKeyPbkdf2WithSalt")]
pub fn derive_secret_key_pbkdf2_with_salt(
    password: &[u8],
    salt: &[u8],
    iterations: Option<u32>,
) -> Result<KeyDerivationResult, JsValue> {
    let (secret_key, parameters) =
        Pbkdf2::with_params(iterations.unwrap_or(DEFAULT_PBKDF2_ITERATIONS))
            .derive_with_salt(password, salt)?;
    Ok(KeyDerivationResult {
        secret_key,
        parameters,
    })
}

#[wasm_bindgen(js_name = "deriveSecretKeyArgon2")]
pub fn derive_secret_key_argon2(
    password: &[u8],
    parameters: &Argon2Parameters,
) -> Result<KeyDerivationResult, JsValue> {
    let (secret_key, derivation_params) =
        Argon2::with_params(parameters.clone()).derive(password)?;
    Ok(KeyDerivationResult {
        secret_key,
        parameters: derivation_params,
    })
}

/// Build `DerivationParameters` from the given `Argon2Parameters` without performing any key
/// derivation.  The result can be passed to `hashPasswordWithParams`.
#[wasm_bindgen(js_name = "getArgon2DerivationParameters")]
pub fn get_argon2_derivation_parameters(parameters: &Argon2Parameters) -> Vec<u8> {
    Argon2::with_params(parameters.clone()).parameters().into()
}

/// Build `DerivationParameters` for PBKDF2 with the given iteration count without performing
/// any key derivation.  The result can be passed to `hashPasswordWithParams`.
#[wasm_bindgen(js_name = "getPbkdf2DerivationParameters")]
pub fn get_pbkdf2_derivation_parameters(iterations: Option<u32>) -> Result<Vec<u8>, JsValue> {
    let it = iterations.unwrap_or(DEFAULT_PBKDF2_ITERATIONS);
    Ok(Pbkdf2::with_params(it).parameters()?.into())
}

#[wasm_bindgen(js_name = "validateHeader")]
pub fn validate_header(data: &[u8], data_type: DataType) -> bool {
    utils::validate_header(data, data_type)
}

/// Temporarly binded here for a specific use case, don't rely on this.
#[wasm_bindgen(js_name = "scryptSimple")]
pub fn scrypt_simple(password: &[u8], salt: &[u8], log_n: u8, r: u32, p: u32) -> String {
    utils::scrypt_simple(password, salt, log_n, r, p)
}

#[wasm_bindgen]
pub fn base64encode(data: &[u8]) -> String {
    utils::base64_encode(data)
}

#[wasm_bindgen]
pub fn base64decode(data: &str) -> Result<Vec<u8>, JsValue> {
    Ok(utils::base64_decode(data)?)
}

#[wasm_bindgen(js_name = "base64urlEncode")]
pub fn base64url_encode(data: &[u8]) -> String {
    utils::base64_encode_url(data)
}

#[wasm_bindgen(js_name = "base64urlDecode")]
pub fn base64url_decode(data: &str) -> Result<Vec<u8>, JsValue> {
    Ok(utils::base64_decode_url(data)?)
}

#[wasm_bindgen(js_name = "deriveEncryptWithPassword")]
pub fn derive_encrypt_with_password(
    data: &[u8],
    password: &[u8],
    aad: Option<Vec<u8>>,
    params: Option<DerivationParameters>,
    version: Option<CiphertextVersion>,
) -> Result<Vec<u8>, JsValue> {
    let params = params.unwrap_or_else(|| Argon2::new().parameters());
    Ok(derive_encrypt::encrypt_with_password_and_aad(
        data,
        password,
        &aad.unwrap_or_default(),
        params,
        version.unwrap_or(CiphertextVersion::Latest),
    )?
    .into())
}

#[wasm_bindgen(js_name = "deriveDecryptWithPassword")]
pub fn derive_decrypt_with_password(
    data: &[u8],
    password: &[u8],
    aad: Option<Vec<u8>>,
) -> Result<Vec<u8>, JsValue> {
    Ok(derive_encrypt::KdfEncryptedData::try_from(data)?
        .decrypt_with_password_and_aad(password, &aad.unwrap_or_default())?)
}

#[wasm_bindgen]
impl KeyPair {
    pub fn generate(version: Option<KeyVersion>) -> KeyPair {
        key::generate_keypair(version.unwrap_or(KeyVersion::Latest)).into()
    }

    #[wasm_bindgen(js_name = "getPublicKey")]
    pub fn get_public_key(&self) -> PublicKey {
        self.public_key.clone()
    }

    #[wasm_bindgen(js_name = "getPrivateKey")]
    pub fn get_private_key(&self) -> PrivateKey {
        self.private_key.clone()
    }

    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> KeyVersion {
        self.public_key.version()
    }
}

#[wasm_bindgen]
impl PublicKey {
    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> KeyVersion {
        self.version()
    }

    #[wasm_bindgen]
    pub fn encapsulate(
        &self,
        version: Option<KeyEncapsulationVersion>,
    ) -> Result<EncapsulationResult, JsValue> {
        encapsulate(self, version)
    }
}

#[wasm_bindgen]
impl PrivateKey {
    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> KeyVersion {
        self.version()
    }

    #[wasm_bindgen(js_name = "mixKeyExchange")]
    pub fn mix_key_exchange(&self, public_key: &PublicKey) -> Result<Vec<u8>, JsValue> {
        mix_key_exchange(self, public_key)
    }

    #[wasm_bindgen]
    pub fn decapsulate(&self, encapsulated_key: &EncapsulatedKey) -> Result<SecretKey, JsValue> {
        Ok(key_encapsulation::decapsulate(self, encapsulated_key)?)
    }
}

#[wasm_bindgen]
impl SecretKey {
    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> KeyVersion {
        self.version()
    }

    #[wasm_bindgen]
    pub fn generate(version: Option<KeyVersion>) -> SecretKey {
        key::generate_secret_key(version.unwrap_or(KeyVersion::Latest))
    }
}

#[wasm_bindgen]
impl SigningPublicKey {
    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> SigningKeyVersion {
        self.version()
    }
}

#[wasm_bindgen]
impl SigningKeyPair {
    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> SigningKeyVersion {
        self.version()
    }

    #[wasm_bindgen]
    pub fn sign(&self, data: &[u8], version: Option<SignatureVersion>) -> Signature {
        signature::sign(data, self, version.unwrap_or(SignatureVersion::Latest))
    }
}

#[wasm_bindgen]
impl DerivationParameters {
    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> KeyDerivationVersion {
        self.version()
    }

    #[wasm_bindgen(js_name = "derive")]
    pub fn js_derive(&self, password: &[u8]) -> Result<SecretKey, JsValue> {
        Ok(self.derive(password)?)
    }
}

#[wasm_bindgen]
impl EncapsulationResult {
    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> Result<KeyEncapsulationVersion, JsValue> {
        Ok(EncapsulatedKey::try_from(self.encapsulated_key.as_slice())?.version())
    }

    #[wasm_bindgen(js_name = "getEncapsulatedKey")]
    pub fn get_encapsulated_key(&self) -> Result<EncapsulatedKey, JsValue> {
        Ok(EncapsulatedKey::try_from(self.encapsulated_key.as_slice())?)
    }
}

#[wasm_bindgen]
impl EncapsulatedKey {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<EncapsulatedKey, JsValue> {
        Ok(EncapsulatedKey::try_from(buffer)?)
    }

    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> KeyEncapsulationVersion {
        self.version()
    }
}

#[wasm_bindgen]
impl Ciphertext {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<Ciphertext, JsValue> {
        Ok(Ciphertext::try_from(buffer)?)
    }

    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> CiphertextVersion {
        self.version()
    }

    #[wasm_bindgen]
    pub fn encrypt(
        data: &[u8],
        key: &[u8],
        aad: Option<Vec<u8>>,
        version: Option<CiphertextVersion>,
    ) -> Result<Ciphertext, JsValue> {
        Ok(ciphertext::encrypt_with_aad(
            data,
            key,
            &aad.unwrap_or_default(),
            version.unwrap_or(CiphertextVersion::Latest),
        )?)
    }

    #[wasm_bindgen(js_name = "encryptWithSecretKey")]
    pub fn encrypt_with_secret_key(
        data: &[u8],
        key: &SecretKey,
        aad: Option<Vec<u8>>,
        version: Option<CiphertextVersion>,
    ) -> Result<Ciphertext, JsValue> {
        Ok(ciphertext::encrypt_with_aad(
            data,
            key.as_bytes(),
            &aad.unwrap_or_default(),
            version.unwrap_or(CiphertextVersion::Latest),
        )?)
    }

    #[wasm_bindgen(js_name = "encryptAsymmetric")]
    pub fn encrypt_asymmetric(
        data: &[u8],
        key: &PublicKey,
        aad: Option<Vec<u8>>,
        version: Option<CiphertextVersion>,
    ) -> Result<Ciphertext, JsValue> {
        Ok(ciphertext::encrypt_asymmetric_with_aad(
            data,
            key,
            &aad.unwrap_or_default(),
            version.unwrap_or(CiphertextVersion::Latest),
        )?)
    }

    #[wasm_bindgen(js_name = "decrypt")]
    pub fn js_decrypt(&self, key: &[u8], aad: Option<Vec<u8>>) -> Result<Vec<u8>, JsValue> {
        Ok(self.decrypt_with_aad(key, &aad.unwrap_or_default())?)
    }

    #[wasm_bindgen(js_name = "decryptWithSecretKey")]
    pub fn js_decrypt_with_secret_key(
        &self,
        key: &SecretKey,
        aad: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, JsValue> {
        Ok(self.decrypt_with_aad(key.as_bytes(), &aad.unwrap_or_default())?)
    }

    #[wasm_bindgen(js_name = "decryptAsymmetric")]
    pub fn js_decrypt_asymmetric(
        &self,
        key: &PrivateKey,
        aad: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, JsValue> {
        Ok(self.decrypt_asymmetric_with_aad(key, &aad.unwrap_or_default())?)
    }
}

#[wasm_bindgen]
impl Signature {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<Signature, JsValue> {
        Ok(Signature::try_from(buffer)?)
    }

    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> SignatureVersion {
        self.version()
    }

    #[wasm_bindgen(js_name = "verify")]
    pub fn js_verify(&self, data: &[u8], public_key: &SigningPublicKey) -> bool {
        self.verify(data, public_key)
    }
}

#[wasm_bindgen]
impl PasswordHash {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<PasswordHash, JsValue> {
        Ok(PasswordHash::try_from(buffer)?)
    }

    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> PasswordHashVersion {
        self.version()
    }

    #[wasm_bindgen]
    pub fn hash(
        password: &[u8],
        version: Option<PasswordHashVersion>,
    ) -> Result<PasswordHash, JsValue> {
        Ok(password_hash::hash_password(
            password,
            version.unwrap_or(PasswordHashVersion::Latest),
        )?)
    }

    #[wasm_bindgen]
    pub fn verify(&self, password: &[u8]) -> bool {
        self.verify_password(password)
    }
}

#[wasm_bindgen]
impl Share {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<Share, JsValue> {
        Ok(Share::try_from(buffer)?)
    }

    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> SecretSharingVersion {
        self.version()
    }

    #[wasm_bindgen]
    pub fn generate(
        n_shares: u8,
        threshold: u8,
        length: Option<usize>,
        version: Option<SecretSharingVersion>,
    ) -> Result<Vec<Share>, JsValue> {
        Ok(secret_sharing::generate_shared_key(
            n_shares,
            threshold,
            length.unwrap_or(32),
            version.unwrap_or(SecretSharingVersion::Latest),
        )?)
    }

    /// Recovers the secret from the given shares.
    ///
    /// The `Share` objects are consumed: they are freed by this call, even when it throws, and cannot be used afterwards.
    #[wasm_bindgen]
    pub fn join(shares: Vec<Share>) -> Result<Vec<u8>, JsValue> {
        Ok(secret_sharing::join_shares(&shares)?)
    }
}

#[wasm_bindgen]
impl KdfEncryptedData {
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.clone().into()
    }

    #[wasm_bindgen(js_name = "fromBytes")]
    pub fn from_bytes(buffer: &[u8]) -> Result<KdfEncryptedData, JsValue> {
        Ok(KdfEncryptedData::try_from(buffer)?)
    }

    #[wasm_bindgen(js_name = "version")]
    pub fn js_version(&self) -> KdfEncryptedDataVersion {
        self.version()
    }

    #[wasm_bindgen]
    pub fn encrypt(
        data: &[u8],
        password: &[u8],
        parameters: &DerivationParameters,
        aad: Option<Vec<u8>>,
        version: Option<CiphertextVersion>,
    ) -> Result<KdfEncryptedData, JsValue> {
        Ok(derive_encrypt::encrypt_with_password_and_aad(
            data,
            password,
            &aad.unwrap_or_default(),
            parameters.clone(),
            version.unwrap_or(CiphertextVersion::Latest),
        )?)
    }

    #[wasm_bindgen]
    pub fn decrypt(&self, password: &[u8], aad: Option<Vec<u8>>) -> Result<Vec<u8>, JsValue> {
        Ok(self.decrypt_with_password_and_aad(password, &aad.unwrap_or_default())?)
    }
}

#[wasm_bindgen(js_name = "getVersion")]
pub fn get_version(data: &[u8], data_type: DataType) -> Result<u16, JsValue> {
    Ok(utils::get_version(data, data_type)?)
}
