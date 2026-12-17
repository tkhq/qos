//! Key roles, typed public keys and ids, signatures, targets, envelopes,
//! and seed files.

mod common;

use common::{SEED_HEX, quorum};
use qos_key_set::Error::SeedFile;
use qos_key_set::{
	Envelope, EphemeralKeyId, EphemeralKeys, Error, KeyId,
	OneTimeDecryptionKey, OneTimeTargetKeyId, OperatorKeyId, OperatorKeys,
	QuorumKeyId, Signature, SignedTarget, TypedKeyId, VerifiedTarget,
	VerifyingKey,
	domain::{
		EncryptionDomain, KEY_FORWARD, MANIFEST_APPROVAL, SHARE_APPROVAL,
		SHARE_POST,
	},
	legacy,
	seed::{EphemeralSeed, OperatorSeed, QuorumSeed},
};
use std::fs;

fn ephemeral(hex: &str) -> EphemeralKeys {
	let seed = format!("eph-seed-v1:{hex}");
	let seed = EphemeralSeed::from_file_contents(&seed).unwrap();
	EphemeralKeys::from_seed(seed).unwrap()
}

fn operator(byte: u8) -> OperatorKeys {
	let hex = qos_encoding::hex::encode(&[byte; 32]);
	OperatorKeys::from_seed(
		OperatorSeed::from_file_contents(&format!("op-seed-v1:{hex}")).unwrap(),
	)
	.unwrap()
}

fn verified_target(
	domain: EncryptionDomain,
) -> (OneTimeDecryptionKey, VerifiedTarget) {
	let binding = [7; 32];
	let enclave_keys = ephemeral(SEED_HEX);
	let (enclave_decryption_key, target) =
		enclave_keys.new_target(domain, &binding).unwrap();

	let target = SignedTarget::from_cbor(&target.to_cbor()).unwrap();
	let verified_target =
		target.verify(enclave_keys.auth_key(), domain, &binding).unwrap();
	(enclave_decryption_key, verified_target)
}

fn flip(bytes: &[u8], i: usize) -> Vec<u8> {
	let mut bytes = bytes.to_vec();
	bytes[i] ^= 1;
	bytes
}

#[test]
fn signatures_verify_only_for_their_key_domain_and_message() {
	let signer = operator(1);
	let sig = signer.sign(MANIFEST_APPROVAL, b"message").unwrap();
	let hedged = signer.sign(MANIFEST_APPROVAL, b"message").unwrap();
	assert_ne!(hedged, sig);

	let key = signer.auth_key();
	key.verify(MANIFEST_APPROVAL, b"message", &hedged).unwrap();
	assert_eq!(
		key.verify(MANIFEST_APPROVAL, b"other", &sig),
		Err(Error::Signature)
	);

	let record = sig.to_cbor();
	// The protected header encodes alg -50 as 0x38 0x31, then kid.
	assert_eq!(&record[10..12], &[0x38, 0x31]);
	assert_eq!(Signature::from_cbor(&flip(&record, 11)), Err(Error::Signature));

	assert_eq!(&record[15..47], key.id().key_id().digest());
	for (field, at) in [("kid", 15), ("signature", record.len() - 1)] {
		let changed = Signature::from_cbor(&flip(&record, at)).unwrap();
		let result = key.verify(MANIFEST_APPROVAL, b"message", &changed);
		assert_eq!(result, Err(Error::Signature), "{field}");
	}

	let other = operator(2);

	for (domain, wrong) in [
		(MANIFEST_APPROVAL, SHARE_APPROVAL),
		(SHARE_APPROVAL, MANIFEST_APPROVAL),
	] {
		let sig = signer.sign(domain, b"manifest").unwrap();
		let key = signer.auth_key();

		key.verify(domain, b"manifest", &sig).unwrap();
		assert_eq!(key.verify(wrong, b"manifest", &sig), Err(Error::Signature));
		assert_eq!(
			other.auth_key().verify(domain, b"manifest", &sig),
			Err(Error::Signature)
		);
	}
}

#[test]
fn enclave_decrypts_only_an_unchanged_share_from_a_share_set_member() {
	let (enclave_decryption_key, enclave_target) = verified_target(SHARE_POST);
	let bytes = enclave_target.encrypt(b"share").unwrap().to_cbor();
	let encrypted_share = Envelope::from_cbor(&bytes).unwrap();
	assert_eq!(
		enclave_decryption_key.decrypt(&encrypted_share).unwrap().as_slice(),
		b"share"
	);

	// The hybrid encapsulation starts at byte 48 with 1568 ML-KEM bytes.
	let encapsulated_key_offset = 48;
	let p384 = encapsulated_key_offset + 1568;
	assert_eq!(bytes[p384], 0x04); // uncompressed point

	let tag = bytes.len() - 16;
	let payload = tag - b"share".len();

	for index in [12, encapsulated_key_offset, p384, payload, tag] {
		let (enclave_decryption_key, enclave_target) =
			verified_target(SHARE_POST);
		let bytes = enclave_target.encrypt(b"share").unwrap().to_cbor();
		let tampered_share = Envelope::from_cbor(&flip(&bytes, index)).unwrap();
		assert_eq!(
			enclave_decryption_key.decrypt(&tampered_share),
			Err(Error::Decryption),
			"byte {index}"
		);
	}
}

#[test]
fn envelope_parsing_rejects_other_labels_alg_and_lengths() {
	let (_, key) = verified_target(SHARE_POST);
	let bytes = key.encrypt(b"").unwrap().to_cbor();

	for (at, value, error) in [
		(2, 7, Error::Schema),   // wrong type
		(8, 2, Error::Envelope), // unknown algorithm
	] {
		let mut bad = bytes.clone();
		bad[at] = value;
		assert_eq!(Envelope::from_cbor(&bad), Err(error), "offset {at}");
	}

	let mut short_kid = bytes.clone();
	short_kid[11] = 31;
	short_kid.remove(12);
	assert_eq!(Envelope::from_cbor(&short_kid), Err(Error::Envelope));

	let mut short_ciphertext = bytes.clone();
	short_ciphertext.truncate(bytes.len() - 1);
	short_ciphertext[bytes.len() - 17] = 0x4f; // CBOR byte string of length 15
	assert_eq!(Envelope::from_cbor(&short_ciphertext), Err(Error::Envelope));

	assert_eq!(
		Envelope::from_cbor(&[&bytes[..], &[0]].concat()),
		Err(Error::Cbor)
	);
}

#[test]
fn pinned_keys_load_only_against_their_own_id() {
	let op = operator(1);
	let id = op.auth_key().id();
	let record = op.auth_key().to_cbor();
	assert_eq!(
		VerifyingKey::from_pinned(&id, &record).unwrap(),
		*op.auth_key()
	);

	let other = quorum().to_cbor();
	let quorum_id = QuorumKeyId::try_from(*id.key_id()).unwrap();
	assert_eq!(
		VerifyingKey::from_pinned(&quorum_id, &other),
		Err(Error::KeyId)
	);
	assert_eq!(VerifyingKey::from_pinned(&id, &other), Err(Error::KeyId));

	let auth_id = ephemeral(SEED_HEX).auth_key().id();
	assert_eq!(VerifyingKey::from_pinned(&auth_id, &other), Err(Error::KeyId));
}

#[test]
fn key_ids_accept_only_suites_allowed_for_the_role() {
	let signing = *quorum().id().key_id();
	let target_id = *verified_target(SHARE_POST).1.id().key_id();
	let legacy = *p256_id().key_id();

	for (id, quorum, operator, ephemeral, target, p256) in [
		(signing, true, true, true, false, false),
		(target_id, false, false, false, true, false),
		(legacy, true, false, false, false, true),
	] {
		let text = id.to_string();
		assert_eq!(text.parse::<KeyId>(), Ok(id));

		assert_eq!(text.parse::<QuorumKeyId>().is_ok(), quorum, "{id}");
		assert_eq!(text.parse::<OperatorKeyId>().is_ok(), operator, "{id}");
		assert_eq!(text.parse::<EphemeralKeyId>().is_ok(), ephemeral, "{id}");
		assert_eq!(text.parse::<OneTimeTargetKeyId>().is_ok(), target, "{id}");
		assert_eq!(text.parse::<legacy::P256KeyId>().is_ok(), p256, "{id}");
	}
}

#[test]
fn signed_targets_reject_wrong_signers_and_invalid_records() {
	let binding = [7; 32];
	let (_, target) =
		ephemeral(SEED_HEX).new_target(KEY_FORWARD, &binding).unwrap();
	let bytes = target.to_cbor();
	assert_eq!(bytes.len(), 6429);

	let other = ephemeral(&"01".repeat(32));
	let result = target.verify(other.auth_key(), KEY_FORWARD, &binding);
	assert_eq!(result.unwrap_err(), Error::Signature);

	let mut other_type = bytes.clone();
	other_type[2] = 8;

	let label = KEY_FORWARD.label().as_bytes();
	let at = bytes.windows(label.len()).position(|w| w == label).unwrap();
	let mut unknown_domain = bytes.clone();
	unknown_domain[at] = b'x';

	for (bad, error) in [
		(other_type, Error::Schema),
		(unknown_domain, Error::Target),
		([&bytes[..], &[0]].concat(), Error::Cbor),
	] {
		assert_eq!(SignedTarget::from_cbor(&bad), Err(error));
	}
}

fn p256_id() -> legacy::P256KeyId {
	let pair = qos_p256::P256Pair::generate().unwrap();
	legacy::P256KeyId::from_public_key(&pair.public_key())
}

#[test]
fn ephemeral_key_id_round_trips_and_rejects_other_suites() {
	let auth = ephemeral(SEED_HEX).auth_key().id();
	assert_eq!(EphemeralKeyId::from_cbor(&auth.to_cbor()), Ok(auth));
	let target = verified_target(SHARE_POST).1.id();
	for other in [p256_id().to_cbor(), target.to_cbor()] {
		assert_eq!(EphemeralKeyId::from_cbor(&other), Err(Error::KeyId));
	}
}

#[test]
fn new_enclave_accepts_only_a_forwarded_seed_for_the_pinned_quorum_key() {
	let pinned = quorum().id();
	for (seed_hex, expected) in
		[(SEED_HEX.to_owned(), Ok(())), ("01".repeat(32), Err(Error::KeyId))]
	{
		let (new_enclave_decryption_key, new_enclave_target) =
			verified_target(KEY_FORWARD);
		let encrypted_quorum_seed =
			new_enclave_target.encrypt(seed_hex.as_bytes()).unwrap().to_cbor();

		let encrypted_quorum_seed =
			Envelope::from_cbor(&encrypted_quorum_seed).unwrap();
		let plaintext =
			new_enclave_decryption_key.decrypt(&encrypted_quorum_seed).unwrap();
		let seed = QuorumSeed::from_file_contents(
			std::str::from_utf8(&plaintext).unwrap(),
		)
		.unwrap();
		assert_eq!(seed.check_id(&pinned), expected);
	}
}

#[test]
fn seed_files_load_only_as_their_own_kind() {
	let dir =
		std::env::temp_dir().join(format!("qos_seeds_{}", std::process::id()));
	fs::create_dir(&dir).unwrap();
	let path = dir.join("seed");

	let quorum_id = quorum().id();
	let eph_id = ephemeral(SEED_HEX).auth_key().id();
	let op_seed = format!("op-seed-v1:{SEED_HEX}");
	let op = OperatorSeed::from_file_contents(&op_seed).unwrap();
	let op_id = OperatorKeys::from_seed(op).unwrap().auth_key().id();

	for (prefix, expected_quorum, expected_eph, expected_op) in [
		("", Ok(quorum_id), Err(SeedFile), Err(SeedFile)),
		("eph-seed-v1:", Err(SeedFile), Ok(eph_id), Err(SeedFile)),
		("op-seed-v1:", Err(SeedFile), Err(SeedFile), Ok(op_id)),
	] {
		fs::write(&path, format!("{prefix}{SEED_HEX}\n")).unwrap();

		let quorum =
			QuorumSeed::from_file(&path).and_then(QuorumSeed::verifying_key);
		let eph =
			EphemeralSeed::from_file(&path).and_then(EphemeralKeys::from_seed);
		let op =
			OperatorSeed::from_file(&path).and_then(OperatorKeys::from_seed);

		assert_eq!(quorum.map(|k| k.id()), expected_quorum);
		assert_eq!(eph.map(|k| k.auth_key().id()), expected_eph);
		assert_eq!(op.map(|k| k.auth_key().id()), expected_op);
	}

	fs::write(&path, [0xff; 76]).unwrap();
	assert_eq!(EphemeralSeed::from_file(&path).unwrap_err(), Error::SeedFile);

	fs::remove_dir_all(dir).unwrap();
	assert!(matches!(
		QuorumSeed::from_file(path),
		Err(Error::SeedFileRead(std::io::ErrorKind::NotFound))
	));
}

#[test]
fn the_decoder_refuses_cbor_outside_the_deterministic_profile() {
	let nested = |depth| [vec![0x81; depth], vec![0]].concat();
	assert_eq!(KeyId::from_cbor(&nested(16)), Err(Error::Schema));
	assert_eq!(KeyId::from_cbor(&nested(17)), Err(Error::Cbor));

	for bad in [
		"f90000",
		"fb0000000000000000", // floats
		"f7",
		"f820",
		"1c",
		"ff",                 // unsupported simple values, reserved and break
		"3b8000000000000000", // below i64::MIN
		"62fffe",             // invalid UTF-8
		"5f40ff",
		"9fff",     // indefinite string and array
		"59000100", // non-minimal length
		"5affffffff",
		"8200",
		"", // truncated
	] {
		let bytes = qos_encoding::hex::decode(bad).unwrap();
		assert_eq!(KeyId::from_cbor(&bytes), Err(Error::Cbor), "{bad}");
	}

	for valid in ["f4", "f5", "f6", "3b7fffffffffffffff", "c100"] {
		let bytes = qos_encoding::hex::decode(valid).unwrap();
		assert_eq!(KeyId::from_cbor(&bytes), Err(Error::Schema), "{valid}");
	}
}

#[test]
fn raw_fingerprints_and_qos_key_ids_hash_different_representations() {
	let public =
		qos_crypto::ml_dsa::SigningKey::from_seed(&[7; 32]).verifying_key();
	let fingerprint = public.sha256_fingerprint();
	let key = qos_key_set::CoseKey::MlDsa87(public);
	let id = key.key_id();
	assert_eq!(fingerprint, qos_crypto::sha_256(key.public_key()));
	assert_ne!(id.digest(), &fingerprint);
	assert_eq!(qos_key_set::CoseKey::parse(&key.to_cbor(), &id).unwrap(), key);
}
