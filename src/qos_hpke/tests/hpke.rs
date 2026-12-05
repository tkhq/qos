//! Black-box tests of sealing and opening envelopes.

use qos_hpke::{
	ENVELOPE_VERSION, Envelope, FRODOKEM_640_KEM_ID, FrodoKem640, HpkeError,
	Kem, MlKem768, PrivateKey, PublicKey, open, seal,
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
	seal_then_open_recovers_plaintext::<MlKem768>();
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

	let mut no_ciphertext = envelope;
	no_ciphertext.ciphertext.clear();
	assert_eq!(open(&recipient, INFO, AAD, &no_ciphertext), open_failed);
}

#[test]
fn open_rejects_tampered_enc_ciphertext_info_and_aad() {
	open_rejects_tampering::<MlKem768>();
	open_rejects_tampering::<FrodoKem640>();
}

#[test]
fn open_rejects_envelope_sealed_for_another_kem() {
	let ml_kem = key::<MlKem768>(1);
	let frodo = key::<FrodoKem640>(1);

	assert_eq!(
		open(&frodo, INFO, AAD, &sealed(&ml_kem)),
		Err(HpkeError::KemMismatch {
			expected: FRODOKEM_640_KEM_ID,
			found: 0x0041
		})
	);
	assert_eq!(
		open(&ml_kem, INFO, AAD, &sealed(&frodo)),
		Err(HpkeError::KemMismatch {
			expected: 0x0041,
			found: FRODOKEM_640_KEM_ID
		})
	);

	let mut relabelled = sealed(&frodo);
	relabelled.kem_id = 0x0041;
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
	open_rejects_other_recipient_and_version::<MlKem768>();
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
	info_too_long_is_an_error::<MlKem768>();
	info_too_long_is_an_error::<FrodoKem640>();
}

fn public_key_hex<K: Kem>(seed_byte: u8) -> String {
	qos_hex::encode(&key::<K>(seed_byte).public_key().to_bytes())
}

#[test]
fn from_seed_derives_the_same_pinned_key_pair() {
	for (pinned_prefix, derived) in [
		(
			"a23c0004411f49533c84d22e15f47f4f68400f634fc4d765a2e4ba74a7ad8311",
			public_key_hex::<MlKem768>(7),
		),
		(
			"1d42cc905208db7f2bfba49b2f5ddba7bcb9ac5486ea9ef6588c1d319517c974",
			public_key_hex::<FrodoKem640>(7),
		),
	] {
		assert!(derived.starts_with(pinned_prefix), "{}", &derived[..64]);
	}
	assert_eq!(public_key_hex::<MlKem768>(7), public_key_hex::<MlKem768>(7));
	assert_ne!(public_key_hex::<MlKem768>(7), public_key_hex::<MlKem768>(8));
	assert_eq!(
		public_key_hex::<FrodoKem640>(7),
		public_key_hex::<FrodoKem640>(7)
	);
	assert_ne!(
		public_key_hex::<FrodoKem640>(7),
		public_key_hex::<FrodoKem640>(8)
	);

	let envelope = sealed(&key::<FrodoKem640>(7));
	assert_eq!(
		*open(&key::<FrodoKem640>(7), INFO, AAD, &envelope).unwrap(),
		PLAINTEXT
	);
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
	// (public key, enc, ciphertext of 16 plaintext bytes, borsh envelope)
	assert_eq!(encoded_sizes::<MlKem768>(), (1184, 1088, 32, 1131));
	assert_eq!(encoded_sizes::<FrodoKem640>(), (9616, 9752, 32, 9795));
}

#[test]
fn public_key_from_bytes_rejects_malformed_keys() {
	let ml_kem = key::<MlKem768>(1).public_key().to_bytes();
	let frodo = key::<FrodoKem640>(1).public_key().to_bytes();

	for bytes in [&ml_kem[1..], &[], &frodo[..]] {
		assert!(matches!(
			PublicKey::<MlKem768>::from_bytes(bytes),
			Err(HpkeError::InvalidPublicKey)
		));
	}
	assert!(matches!(
		PublicKey::<MlKem768>::from_bytes(&[0xff; 1184]),
		Err(HpkeError::InvalidPublicKey)
	));
	for bytes in [&frodo[1..], &[], &ml_kem[..]] {
		assert!(matches!(
			PublicKey::<FrodoKem640>::from_bytes(bytes),
			Err(HpkeError::InvalidPublicKey)
		));
	}
}
