use devolutions_crypto::{
    CiphertextVersion, DataType, Error, KdfEncryptedDataVersion, KeyDerivationVersion,
    KeyEncapsulationVersion, KeyVersion, OnlineCiphertextVersion, PasswordHashVersion,
    SecretSharingVersion, SignatureVersion, SigningKeyVersion,
    ciphertext::{Ciphertext, encrypt, encrypt_asymmetric},
    derive_encrypt::KdfEncryptedData,
    key::{PrivateKey, PublicKey, SecretKey, generate_keypair, generate_secret_key},
    key_derivation::{Argon2, DerivationParameters, Pbkdf2},
    key_encapsulation::{EncapsulatedKey, encapsulate},
    online_ciphertext::{OnlineCiphertextEncryptor, OnlineCiphertextHeader},
    password_hash::{PasswordHash, hash_password},
    secret_sharing::{Share, generate_shared_key},
    signature::{Signature, sign},
    signing_key::{SigningKeyPair, SigningPublicKey, generate_signing_keypair},
    utils::get_version,
};

fn bytes<T: Into<Vec<u8>>>(value: T) -> Vec<u8> {
    value.into()
}

#[test]
fn ciphertext_version() {
    let key = [7u8; 32];
    let keypair = generate_keypair(KeyVersion::V1);

    for version in [CiphertextVersion::V1, CiphertextVersion::V2] {
        let ciphertext = encrypt(b"data", &key, version).unwrap();
        assert_eq!(ciphertext.version(), version);

        let parsed = Ciphertext::try_from(bytes(ciphertext).as_slice()).unwrap();
        assert_eq!(parsed.version(), version);
    }

    let ciphertext = encrypt(b"data", &key, CiphertextVersion::Latest).unwrap();
    assert_ne!(ciphertext.version(), CiphertextVersion::Latest);

    let asymmetric =
        encrypt_asymmetric(b"data", &keypair.public_key, CiphertextVersion::V2).unwrap();
    assert_eq!(asymmetric.version(), CiphertextVersion::V2);

    let pq_keypair = generate_keypair(KeyVersion::V2);
    let v3 = encrypt_asymmetric(b"data", &pq_keypair.public_key, CiphertextVersion::V3).unwrap();
    assert_eq!(v3.version(), CiphertextVersion::V3);
}

#[test]
fn key_versions() {
    for version in [KeyVersion::V1, KeyVersion::V2] {
        let keypair = generate_keypair(version);
        assert_eq!(keypair.version(), version);
        assert_eq!(keypair.public_key.version(), version);
        assert_eq!(keypair.private_key.version(), version);

        let public = PublicKey::try_from(bytes(keypair.public_key.clone()).as_slice()).unwrap();
        let private = PrivateKey::try_from(bytes(keypair.private_key.clone()).as_slice()).unwrap();
        assert_eq!(public.version(), version);
        assert_eq!(private.version(), version);
    }

    let latest = generate_keypair(KeyVersion::Latest);
    assert_ne!(latest.version(), KeyVersion::Latest);

    let secret = generate_secret_key(KeyVersion::V1);
    assert_eq!(secret.version(), KeyVersion::V1);
    let parsed = SecretKey::try_from(bytes(secret).as_slice()).unwrap();
    assert_eq!(parsed.version(), KeyVersion::V1);
}

#[test]
fn signing_versions() {
    let keypair = generate_signing_keypair(SigningKeyVersion::V1);
    assert_eq!(keypair.version(), SigningKeyVersion::V1);
    assert_eq!(keypair.get_public_key().version(), SigningKeyVersion::V1);

    let parsed_pair = SigningKeyPair::try_from(bytes(keypair.clone()).as_slice()).unwrap();
    assert_eq!(parsed_pair.version(), SigningKeyVersion::V1);

    let parsed_public =
        SigningPublicKey::try_from(bytes(keypair.get_public_key()).as_slice()).unwrap();
    assert_eq!(parsed_public.version(), SigningKeyVersion::V1);

    let signature = sign(b"data", &keypair, SignatureVersion::V1);
    assert_eq!(signature.version(), SignatureVersion::V1);
    let parsed = Signature::try_from(bytes(signature).as_slice()).unwrap();
    assert_eq!(parsed.version(), SignatureVersion::V1);
}

#[test]
fn password_hash_versions() {
    let hash = hash_password(b"password", PasswordHashVersion::V1).unwrap();
    assert_eq!(hash.version(), PasswordHashVersion::V1);
    let parsed = PasswordHash::try_from(bytes(hash).as_slice()).unwrap();
    assert_eq!(parsed.version(), PasswordHashVersion::V1);

    let latest = hash_password(b"password", PasswordHashVersion::Latest).unwrap();
    assert_ne!(latest.version(), PasswordHashVersion::Latest);
}

#[test]
fn share_version() {
    let shares = generate_shared_key(3, 2, 32, SecretSharingVersion::V1).unwrap();
    for share in shares {
        assert_eq!(share.version(), SecretSharingVersion::V1);
        let parsed = Share::try_from(bytes(share).as_slice()).unwrap();
        assert_eq!(parsed.version(), SecretSharingVersion::V1);
    }
}

#[test]
fn encapsulated_key_version() {
    let keypair = generate_keypair(KeyVersion::V2);
    let (encapsulated, _) = encapsulate(&keypair.public_key, KeyEncapsulationVersion::V1).unwrap();
    assert_eq!(encapsulated.version(), KeyEncapsulationVersion::V1);
    let parsed = EncapsulatedKey::try_from(bytes(encapsulated).as_slice()).unwrap();
    assert_eq!(parsed.version(), KeyEncapsulationVersion::V1);
}

#[test]
fn derivation_parameters_and_kdf_encrypted_data_versions() {
    let (_, params) = Pbkdf2::with_params(10).derive(b"password").unwrap();
    assert_eq!(params.version(), KeyDerivationVersion::V1);
    let parsed = DerivationParameters::try_from(bytes(params.clone()).as_slice()).unwrap();
    assert_eq!(parsed.version(), KeyDerivationVersion::V1);

    let blob = devolutions_crypto::encrypt_with_password(
        b"secret",
        b"password",
        params,
        CiphertextVersion::V2,
    )
    .unwrap();
    assert_eq!(blob.version(), KdfEncryptedDataVersion::V1);
    let parsed = KdfEncryptedData::try_from(bytes(blob).as_slice()).unwrap();
    assert_eq!(parsed.version(), KdfEncryptedDataVersion::V1);
}

#[test]
fn online_ciphertext_header_version() {
    let encryptor =
        OnlineCiphertextEncryptor::new(&[3u8; 32], b"aad", 1024, OnlineCiphertextVersion::V1)
            .unwrap();
    let header = encryptor.get_header();
    assert_eq!(header.version(), OnlineCiphertextVersion::V1);
    let parsed = OnlineCiphertextHeader::try_from(bytes(&header).as_slice()).unwrap();
    assert_eq!(parsed.version(), OnlineCiphertextVersion::V1);
}

#[test]
fn get_version_matches_object_version() {
    let key = [7u8; 32];
    let keypair = generate_keypair(KeyVersion::V2);

    let ciphertext = bytes(encrypt(b"data", &key, CiphertextVersion::V1).unwrap());
    assert_eq!(get_version(&ciphertext, DataType::Ciphertext).unwrap(), 1);

    let public = bytes(keypair.public_key.clone());
    let private = bytes(keypair.private_key.clone());
    assert_eq!(get_version(&public, DataType::Key).unwrap(), 2);
    assert_eq!(get_version(&private, DataType::Key).unwrap(), 2);

    let secret = bytes(generate_secret_key(KeyVersion::V1));
    assert_eq!(get_version(&secret, DataType::Key).unwrap(), 1);

    let signing = generate_signing_keypair(SigningKeyVersion::V1);
    assert_eq!(
        get_version(&bytes(signing.get_public_key()), DataType::SigningKey).unwrap(),
        1
    );
    assert_eq!(
        get_version(&bytes(signing), DataType::SigningKey).unwrap(),
        1
    );

    let hash = bytes(hash_password(b"password", PasswordHashVersion::V1).unwrap());
    assert_eq!(get_version(&hash, DataType::PasswordHash).unwrap(), 1);

    let (encapsulated, _) =
        encapsulate(&keypair.public_key, KeyEncapsulationVersion::Latest).unwrap();
    assert_eq!(
        get_version(&bytes(encapsulated), DataType::EncapsulatedKey).unwrap(),
        1
    );
}

#[test]
fn get_version_rejects_bad_input() {
    let ciphertext = bytes(encrypt(b"data", &[7u8; 32], CiphertextVersion::V2).unwrap());

    assert!(get_version(&ciphertext, DataType::PasswordHash).is_err());
    assert!(matches!(
        get_version(&ciphertext, DataType::None),
        Err(Error::InvalidDataType)
    ));
    assert!(matches!(
        get_version(&ciphertext[..4], DataType::Ciphertext),
        Err(Error::InvalidLength)
    ));
    assert!(matches!(
        get_version(&[0u8; 8], DataType::Ciphertext),
        Err(Error::InvalidSignature)
    ));

    let mut unknown_version = ciphertext.clone();
    unknown_version[6] = 0xFF;
    assert!(matches!(
        get_version(&unknown_version, DataType::Ciphertext),
        Err(Error::UnknownVersion)
    ));

    let mut latest_placeholder = ciphertext;
    latest_placeholder[6] = 0;
    latest_placeholder[7] = 0;
    assert!(matches!(
        get_version(&latest_placeholder, DataType::Ciphertext),
        Err(Error::UnknownVersion)
    ));
}

#[test]
fn get_version_covers_every_data_type() {
    let shares = generate_shared_key(3, 2, 32, SecretSharingVersion::V1).unwrap();
    let share = bytes(shares.into_iter().next().unwrap());
    assert_eq!(get_version(&share, DataType::Share).unwrap(), 1);

    let signing = generate_signing_keypair(SigningKeyVersion::V1);
    let signature = bytes(sign(b"data", &signing, SignatureVersion::V1));
    assert_eq!(get_version(&signature, DataType::Signature).unwrap(), 1);

    let (_, pbkdf2_params) = Pbkdf2::with_params(10).derive(b"password").unwrap();
    assert_eq!(
        get_version(&bytes(pbkdf2_params.clone()), DataType::KeyDerivation).unwrap(),
        1
    );

    let argon2_params = Argon2::new().parameters();
    assert_eq!(
        get_version(&bytes(argon2_params), DataType::KeyDerivation).unwrap(),
        2
    );

    let blob = devolutions_crypto::encrypt_with_password(
        b"secret",
        b"password",
        pbkdf2_params,
        CiphertextVersion::V2,
    )
    .unwrap();
    assert_eq!(
        get_version(&bytes(blob), DataType::KdfEncryptedData).unwrap(),
        1
    );
}

#[test]
fn ciphertext_versions_round_trip_through_bytes() {
    let key = [7u8; 32];
    let keypair = generate_keypair(KeyVersion::V2);

    let v2 = bytes(encrypt(b"data", &key, CiphertextVersion::V2).unwrap());
    assert_eq!(get_version(&v2, DataType::Ciphertext).unwrap(), 2);
    assert_eq!(
        Ciphertext::try_from(v2.as_slice()).unwrap().version(),
        CiphertextVersion::V2
    );

    let v3 =
        bytes(encrypt_asymmetric(b"data", &keypair.public_key, CiphertextVersion::V3).unwrap());
    assert_eq!(get_version(&v3, DataType::Ciphertext).unwrap(), 3);
    assert_eq!(
        Ciphertext::try_from(v3.as_slice()).unwrap().version(),
        CiphertextVersion::V3
    );
}

#[test]
fn secret_key_requested_as_v2_is_stored_as_v1() {
    let secret = generate_secret_key(KeyVersion::V2);
    assert_eq!(secret.version(), KeyVersion::V1);
    assert_eq!(get_version(&bytes(secret), DataType::Key).unwrap(), 1);
}

#[test]
fn get_version_rejects_a_stored_latest_for_every_data_type() {
    let key = [7u8; 32];
    let keypair = generate_keypair(KeyVersion::V1);
    let signing = generate_signing_keypair(SigningKeyVersion::V1);
    let (_, params) = Pbkdf2::with_params(10).derive(b"password").unwrap();
    let (encapsulated, _) = encapsulate(
        &generate_keypair(KeyVersion::V2).public_key,
        KeyEncapsulationVersion::V1,
    )
    .unwrap();
    let share = generate_shared_key(3, 2, 32, SecretSharingVersion::V1)
        .unwrap()
        .remove(0);
    let blob = devolutions_crypto::encrypt_with_password(
        b"secret",
        b"password",
        params.clone(),
        CiphertextVersion::V2,
    )
    .unwrap();

    let cases: Vec<(Vec<u8>, DataType)> = vec![
        (
            bytes(encrypt(b"data", &key, CiphertextVersion::V2).unwrap()),
            DataType::Ciphertext,
        ),
        (
            bytes(hash_password(b"password", PasswordHashVersion::V1).unwrap()),
            DataType::PasswordHash,
        ),
        (bytes(keypair.public_key), DataType::Key),
        (bytes(keypair.private_key), DataType::Key),
        (bytes(generate_secret_key(KeyVersion::V1)), DataType::Key),
        (bytes(signing.get_public_key()), DataType::SigningKey),
        (bytes(signing.clone()), DataType::SigningKey),
        (bytes(share), DataType::Share),
        (
            bytes(sign(b"data", &signing, SignatureVersion::V1)),
            DataType::Signature,
        ),
        (bytes(params), DataType::KeyDerivation),
        (bytes(blob), DataType::KdfEncryptedData),
        (bytes(encapsulated), DataType::EncapsulatedKey),
    ];

    for (mut data, data_type) in cases {
        assert!(get_version(&data, data_type).unwrap() > 0);
        data[6] = 0;
        data[7] = 0;
        assert!(
            matches!(get_version(&data, data_type), Err(Error::UnknownVersion)),
            "{data_type:?} should reject a stored version 0"
        );
    }
}

#[test]
fn get_version_reports_first_online_ciphertext_version_as_one() {
    let encryptor =
        OnlineCiphertextEncryptor::new(&[3u8; 32], b"aad", 1024, OnlineCiphertextVersion::V1)
            .unwrap();
    let header = bytes(&encryptor.get_header());
    assert_eq!(get_version(&header, DataType::OnlineCiphertext).unwrap(), 1);
}
