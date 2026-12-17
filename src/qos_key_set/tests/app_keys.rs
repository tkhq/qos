//! App keys: derivation from the quorum seed, seed files, app signing
//! domains and encryption to a long-lived app key.

mod common;

use common::{SEED_HEX, quorum};
use qos_key_set::{
	AppDecryptionKey, AppEncryptionKey, AppKeyId, AppKeyName, AppSigningKeys,
	Envelope, Error, TypedKeyId, VerifyingKey,
	domain::{AppEncryptionDomain, SigningDomain},
	seed::{AppDecryptionSeed, AppSigningSeed, QuorumSeed},
};
use std::fs;

const RECEIPT: SigningDomain<AppKeyId> = SigningDomain::app("app/receipt/v1");
const ORDER: SigningDomain<AppKeyId> = SigningDomain::app("app/order/v1");
const REQUEST: AppEncryptionDomain = AppEncryptionDomain::new("app/request/v1");
const BACKUP: AppEncryptionDomain = AppEncryptionDomain::new("app/backup/v1");

fn quorum_seed(hex: &str) -> QuorumSeed {
	QuorumSeed::from_file_contents(hex).unwrap()
}

fn name(name: &str) -> AppKeyName {
	name.parse().unwrap()
}

/// The signing key the enclave derives for `app` and the pivot loads from
/// its seed file contents.
fn signing_app(quorum_hex: &str, app: &str) -> AppSigningKeys {
	let seed = quorum_seed(quorum_hex).app_signing_seed(&name(app)).unwrap();
	let seed =
		AppSigningSeed::from_file_contents(&seed.to_file_contents()).unwrap();
	AppSigningKeys::from_seed(seed)
}

fn decrypting_app(quorum_hex: &str, app: &str) -> AppDecryptionKey {
	let seed = quorum_seed(quorum_hex).app_decryption_seed(&name(app)).unwrap();
	let seed = AppDecryptionSeed::from_file_contents(&seed.to_file_contents())
		.unwrap();
	AppDecryptionKey::from_seed(seed).unwrap()
}

#[test]
fn app_key_names_are_short_lowercase_words() {
	for valid in ["a", "signer", "tx-signer-2", &"a".repeat(32)] {
		assert!(valid.parse::<AppKeyName>().is_ok(), "{valid}");
	}
	for invalid in
		["", "Signer", "2fa", "signer-", "a/b", "a_b", "a.b", &"a".repeat(33)]
	{
		assert_eq!(
			invalid.parse::<AppKeyName>(),
			Err(Error::AppKeyName),
			"{invalid}"
		);
	}
}

#[test]
fn each_app_and_quorum_seed_derives_its_own_stable_keys() {
	let id =
		|quorum_hex: &str, app| signing_app(quorum_hex, app).public_key().id();
	let other_quorum = "01".repeat(32);

	assert_eq!(id(SEED_HEX, "signer"), id(SEED_HEX, "signer"));
	assert_ne!(id(SEED_HEX, "signer"), id(SEED_HEX, "notary"));
	assert_ne!(id(SEED_HEX, "signer"), id(&other_quorum, "signer"));
	assert_ne!(quorum().id().key_id(), id(SEED_HEX, "signer").key_id());
	assert_ne!(
		decrypting_app(SEED_HEX, "signer").public_key().id().key_id().digest(),
		decrypting_app(SEED_HEX, "notary").public_key().id().key_id().digest()
	);
}

#[test]
fn app_signatures_verify_only_for_their_app_domain_and_message() {
	let signer = signing_app(SEED_HEX, "signer");
	let notary = signing_app(SEED_HEX, "notary");
	let key = signer.public_key();

	let sig = signer.sign(RECEIPT, b"receipt").unwrap();
	assert_eq!(key.verify(RECEIPT, b"receipt", &sig), Ok(()));
	assert_eq!(key.verify(RECEIPT, b"other", &sig), Err(Error::Signature));
	assert_eq!(key.verify(ORDER, b"receipt", &sig), Err(Error::Signature));
	assert_eq!(
		notary.public_key().verify(RECEIPT, b"receipt", &sig),
		Err(Error::Signature)
	);

	let pinned = VerifyingKey::from_pinned(&key.id(), &key.to_cbor()).unwrap();
	assert_eq!(pinned, *key);
}

#[test]
fn an_app_decrypts_only_for_its_key_domain_and_aad() {
	let inbox = decrypting_app(SEED_HEX, "inbox");
	let other_app = decrypting_app(SEED_HEX, "other");

	// The client pins the app key by its attested ID.
	let id = inbox.public_key().id();
	let client_key =
		AppEncryptionKey::from_pinned(&id, &inbox.public_key().to_cbor())
			.unwrap();
	assert_eq!(
		AppEncryptionKey::from_pinned(&id, &other_app.public_key().to_cbor()),
		Err(Error::KeyId)
	);

	let envelope =
		client_key.encrypt(REQUEST, b"session 7", b"secret").unwrap();
	let envelope = Envelope::from_cbor(&envelope.to_cbor()).unwrap();

	assert_eq!(
		inbox.decrypt(REQUEST, b"session 7", &envelope).unwrap().as_slice(),
		b"secret"
	);
	// A long-lived key opens the same envelope again.
	assert!(inbox.decrypt(REQUEST, b"session 7", &envelope).is_ok());
	for (domain, aad) in [(BACKUP, &b"session 7"[..]), (REQUEST, b"session 8")]
	{
		assert_eq!(
			inbox.decrypt(domain, aad, &envelope),
			Err(Error::Decryption)
		);
	}
	assert_eq!(
		other_app.decrypt(REQUEST, b"session 7", &envelope),
		Err(Error::Decryption)
	);
}

#[test]
fn app_seed_files_load_only_as_their_own_kind() {
	let dir = std::env::temp_dir()
		.join(format!("qos_app_seeds_{}", std::process::id()));
	fs::create_dir_all(&dir).unwrap();
	let (signing_path, decryption_path) =
		(dir.join("a.signing"), dir.join("a.encryption"));
	let quorum = quorum_seed(SEED_HEX);
	fs::write(
		&signing_path,
		quorum
			.app_signing_seed(&name("a"))
			.unwrap()
			.to_file_contents()
			.as_bytes(),
	)
	.unwrap();
	fs::write(
		&decryption_path,
		quorum
			.app_decryption_seed(&name("a"))
			.unwrap()
			.to_file_contents()
			.as_bytes(),
	)
	.unwrap();

	assert_eq!(
		AppSigningKeys::from_seed_file(&signing_path)
			.unwrap()
			.public_key()
			.id(),
		signing_app(SEED_HEX, "a").public_key().id()
	);
	assert_eq!(
		AppDecryptionKey::from_seed_file(&decryption_path)
			.unwrap()
			.public_key()
			.id(),
		decrypting_app(SEED_HEX, "a").public_key().id()
	);
	assert_eq!(
		AppSigningKeys::from_seed_file(&decryption_path).err(),
		Some(Error::SeedFile)
	);
	assert_eq!(
		AppDecryptionKey::from_seed_file(&signing_path).err(),
		Some(Error::SeedFile)
	);
	assert_eq!(
		QuorumSeed::from_file(&signing_path).err(),
		Some(Error::SeedFile)
	);
	fs::remove_dir_all(dir).unwrap();
}

#[test]
#[should_panic(expected = "domain label lacks its role prefix")]
fn app_domains_must_start_with_app() {
	let _ = SigningDomain::<AppKeyId>::app("qos/manifest-approval/v1");
}
