//! Black-box tests of sealing and opening envelopes.

use hpke::{
	Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _,
	aead::AesGcm256, kdf::HkdfSha256, kem::MlKem1024 as RustCryptoMlKem1024,
};
use qos_hpke::{
	ENVELOPE_VERSION, Envelope, FRODOKEM_640_KEM_ID, FrodoKem640, HpkeError,
	Kem, MlKem1024, PrivateKey, PublicKey, open, seal,
};

const INFO: &[u8] = b"qos_hpke test|share|manifest-hash";
const AAD: &[u8] = b"aad";
const PLAINTEXT: &[u8] = b"quorum key share";

fn key<K: Kem>(seed_byte: u8) -> PrivateKey<K> {
	PrivateKey::from_seed(&[seed_byte; 32])
}

fn sealed<K: Kem>(recipient: &PrivateKey<K>) -> Envelope {
	seal(&recipient.public_key(), INFO, AAD, PLAINTEXT).unwrap()
}

fn seal_then_open_recovers_plaintext<K: Kem>() {
	let recipient = key::<K>(1);
	let envelope = sealed(&recipient);

	assert_eq!(envelope.version, ENVELOPE_VERSION);
	assert_eq!(envelope.kem_id, K::KEM_ID);
	assert_eq!(*open(&recipient, INFO, AAD, &envelope).unwrap(), PLAINTEXT);

	let from_borsh: Envelope =
		borsh::from_slice(&borsh::to_vec(&envelope).unwrap()).unwrap();
	assert_eq!(*open(&recipient, INFO, AAD, &from_borsh).unwrap(), PLAINTEXT);
	let from_json: Envelope =
		serde_json::from_str(&serde_json::to_string(&envelope).unwrap())
			.unwrap();
	assert_eq!(*open(&recipient, INFO, AAD, &from_json).unwrap(), PLAINTEXT);

	let from_public_bytes =
		PublicKey::<K>::from_bytes(&recipient.public_key().to_bytes()).unwrap();
	let envelope = seal(&from_public_bytes, INFO, AAD, PLAINTEXT).unwrap();
	assert_eq!(*open(&recipient, INFO, AAD, &envelope).unwrap(), PLAINTEXT);
}

#[test]
fn seal_then_open_recovers_plaintext_for_both_kems() {
	seal_then_open_recovers_plaintext::<MlKem1024>();
	seal_then_open_recovers_plaintext::<FrodoKem640>();
}

fn open_rejects_tampering<K: Kem>() {
	let recipient = key::<K>(1);
	let envelope = sealed(&recipient);
	let open_failed = Err(HpkeError::OpenFailed);

	for i in [0, envelope.enc.len() / 2, envelope.enc.len() - 1] {
		let mut tampered = envelope.clone();
		tampered.enc[i] ^= 1;
		assert_eq!(open(&recipient, INFO, AAD, &tampered), open_failed);
	}
	for i in [0, envelope.ciphertext.len() - 1] {
		let mut tampered = envelope.clone();
		tampered.ciphertext[i] ^= 1;
		assert_eq!(open(&recipient, INFO, AAD, &tampered), open_failed);
	}
	assert_eq!(
		open(&recipient, b"qos_hpke test|share|other-hash", AAD, &envelope),
		open_failed
	);
	assert_eq!(open(&recipient, INFO, b"other aad", &envelope), open_failed);

	let mut truncated = envelope.clone();
	truncated.enc.pop();
	assert_eq!(
		open(&recipient, INFO, AAD, &truncated),
		Err(HpkeError::InvalidEncappedKey)
	);
	let mut empty = envelope.clone();
	empty.enc.clear();
	assert_eq!(
		open(&recipient, INFO, AAD, &empty),
		Err(HpkeError::InvalidEncappedKey)
	);

	let mut garbage_enc = envelope.clone();
	garbage_enc.enc.fill(0xff);
	assert_eq!(open(&recipient, INFO, AAD, &garbage_enc), open_failed);

	let mut no_ciphertext = envelope;
	no_ciphertext.ciphertext.clear();
	assert_eq!(open(&recipient, INFO, AAD, &no_ciphertext), open_failed);
}

#[test]
fn open_rejects_tampered_enc_ciphertext_info_and_aad() {
	open_rejects_tampering::<MlKem1024>();
	open_rejects_tampering::<FrodoKem640>();
}

#[test]
fn open_rejects_envelope_sealed_for_another_kem() {
	let ml_kem = key::<MlKem1024>(1);
	let frodo = key::<FrodoKem640>(1);

	assert_eq!(
		open(&frodo, INFO, AAD, &sealed(&ml_kem)),
		Err(HpkeError::KemMismatch {
			expected: FRODOKEM_640_KEM_ID,
			found: 0x0042
		})
	);
	assert_eq!(
		open(&ml_kem, INFO, AAD, &sealed(&frodo)),
		Err(HpkeError::KemMismatch {
			expected: 0x0042,
			found: FRODOKEM_640_KEM_ID
		})
	);

	let mut relabelled = sealed(&frodo);
	relabelled.kem_id = 0x0042;
	assert_eq!(
		open(&ml_kem, INFO, AAD, &relabelled),
		Err(HpkeError::InvalidEncappedKey)
	);
}

fn open_rejects_other_recipient_and_version<K: Kem>() {
	let envelope = sealed(&key::<K>(1));

	assert_eq!(
		open(&key::<K>(2), INFO, AAD, &envelope),
		Err(HpkeError::OpenFailed)
	);

	let mut future = envelope;
	future.version = ENVELOPE_VERSION + 1;
	assert_eq!(
		open(&key::<K>(1), INFO, AAD, &future),
		Err(HpkeError::UnsupportedVersion(ENVELOPE_VERSION + 1))
	);
}

#[test]
fn open_rejects_other_recipient_and_unknown_version() {
	open_rejects_other_recipient_and_version::<MlKem1024>();
	open_rejects_other_recipient_and_version::<FrodoKem640>();
}

fn info_too_long_is_an_error<K: Kem>() {
	let recipient = key::<K>(1);
	let longest = vec![0; 65530];
	let envelope = seal(&recipient.public_key(), &longest, AAD, PLAINTEXT)
		.expect("65530 bytes of info is allowed");
	assert_eq!(*open(&recipient, &longest, AAD, &envelope).unwrap(), PLAINTEXT);

	let too_long = vec![0; 65531];
	assert_eq!(
		seal(&recipient.public_key(), &too_long, AAD, PLAINTEXT),
		Err(HpkeError::InfoTooLong)
	);
	assert_eq!(
		open(&recipient, &too_long, AAD, &envelope),
		Err(HpkeError::InfoTooLong)
	);
}

#[test]
fn info_longer_than_65530_bytes_is_an_error_not_a_panic() {
	info_too_long_is_an_error::<MlKem1024>();
	info_too_long_is_an_error::<FrodoKem640>();
}

fn public_key_hex<K: Kem>(seed_byte: u8) -> String {
	qos_hex::encode(&key::<K>(seed_byte).public_key().to_bytes())
}

#[test]
fn from_seed_derives_the_same_pinned_key_pair() {
	for (pinned_prefix, derived) in [
		(
			"f2e61b08a3c5ca7acd0afc5b3fc6213af9aff4b747ef4061382870cb1368fc77",
			public_key_hex::<MlKem1024>(7),
		),
		(
			"1d42cc905208db7f2bfba49b2f5ddba7bcb9ac5486ea9ef6588c1d319517c974",
			public_key_hex::<FrodoKem640>(7),
		),
	] {
		assert!(derived.starts_with(pinned_prefix), "{}", &derived[..64]);
	}
}

fn encoded_sizes<K: Kem>() -> (usize, usize, usize, usize) {
	let recipient = key::<K>(1);
	let envelope = sealed(&recipient);
	(
		recipient.public_key().to_bytes().len(),
		envelope.enc.len(),
		envelope.ciphertext.len(),
		borsh::to_vec(&envelope).unwrap().len(),
	)
}

#[test]
fn encoded_sizes_are_pinned() {
	assert_eq!(encoded_sizes::<MlKem1024>(), (1568, 1568, 32, 1611));
	assert_eq!(encoded_sizes::<FrodoKem640>(), (9616, 9752, 32, 9795));
}

#[test]
fn public_key_from_bytes_rejects_malformed_keys() {
	let ml_kem = key::<MlKem1024>(1).public_key().to_bytes();
	let frodo = key::<FrodoKem640>(1).public_key().to_bytes();

	for bytes in [&ml_kem[1..], &[], &frodo[..]] {
		assert!(matches!(
			PublicKey::<MlKem1024>::from_bytes(bytes),
			Err(HpkeError::InvalidPublicKey)
		));
	}
	assert!(matches!(
		PublicKey::<MlKem1024>::from_bytes(&[0xff; 1568]),
		Err(HpkeError::InvalidPublicKey)
	));
	for bytes in [&frodo[1..], &[], &ml_kem[..]] {
		assert!(matches!(
			PublicKey::<FrodoKem640>::from_bytes(bytes),
			Err(HpkeError::InvalidPublicKey)
		));
	}
}

#[test]
fn ml_kem_derives_the_same_key_pairs_as_rustcrypto_ml_kem() {
	for seed_byte in 0..64u8 {
		let ikm = [seed_byte; 32];
		let (sk, pk) = MlKem1024::derive_keypair(&ikm);
		let (oracle_private, oracle_public) =
			RustCryptoMlKem1024::derive_keypair(&ikm);

		assert_eq!(sk.to_bytes(), oracle_private.to_bytes());
		assert_eq!(pk.to_bytes(), oracle_public.to_bytes());
	}
}

#[test]
fn ml_kem_envelopes_interoperate_with_rustcrypto_ml_kem() {
	let recipient = key::<MlKem1024>(3);
	let (oracle_private, oracle_public) =
		RustCryptoMlKem1024::derive_keypair(&[3; 32]);

	let envelope = sealed(&recipient);
	let enc = <RustCryptoMlKem1024 as hpke::Kem>::EncappedKey::from_bytes(
		&envelope.enc,
	)
	.unwrap();
	let opened =
		hpke::single_shot_open::<AesGcm256, HkdfSha256, RustCryptoMlKem1024>(
			&OpModeR::Base,
			&oracle_private,
			&enc,
			INFO,
			&envelope.ciphertext,
			AAD,
		)
		.unwrap();
	assert_eq!(opened, PLAINTEXT);

	let (enc, ciphertext) =
		hpke::single_shot_seal::<AesGcm256, HkdfSha256, RustCryptoMlKem1024>(
			&OpModeS::Base,
			&oracle_public,
			INFO,
			PLAINTEXT,
			AAD,
		)
		.unwrap();
	let envelope = Envelope {
		version: ENVELOPE_VERSION,
		kem_id: MlKem1024::KEM_ID,
		enc: enc.to_bytes().to_vec(),
		ciphertext,
	};
	assert_eq!(*open(&recipient, INFO, AAD, &envelope).unwrap(), PLAINTEXT);
}

#[test]
fn ml_kem_public_key_check_matches_rustcrypto_ml_kem() {
	let valid = key::<MlKem1024>(1).public_key().to_bytes();
	// Each case writes one 12-bit coefficient: the low one of the first
	// three-byte pair, or the high one of the last pair before rho.
	for (coefficient, last_pair) in [
		(3328u16, false),
		(3329, false),
		(4095, false),
		(3328, true),
		(3329, true),
	] {
		let mut bytes = valid.clone();
		if last_pair {
			let [low, high] = (coefficient << 4).to_le_bytes();
			bytes[1534] = (bytes[1534] & 0x0f) | low;
			bytes[1535] = high;
		} else {
			let [low, high] = coefficient.to_le_bytes();
			bytes[0] = low;
			bytes[1] = (bytes[1] & 0xf0) | high;
		}

		let ours = PublicKey::<MlKem1024>::from_bytes(&bytes);
		let oracle =
			<RustCryptoMlKem1024 as hpke::Kem>::PublicKey::from_bytes(&bytes);
		assert_eq!(ours.is_ok(), coefficient < 3329, "{coefficient}");
		assert_eq!(oracle.is_ok(), coefficient < 3329, "{coefficient}");
	}
}
