//! Legacy quorum seed formats and public key pinning.

mod common;

use common::{SEED_HEX, quorum};
use qos_key_set::{
	Error, QuorumKeyId, QuorumKeys, TypedKeyId, VerifyingKey,
	legacy::{P256KeyId, quorum_key_p256},
	seed::QuorumSeed,
};

#[test]
fn legacy_quorum_seed_formats_derive_the_same_signing_key() {
	let expected = quorum();
	for contents in [
		SEED_HEX.to_uppercase(),
		format!("0x{SEED_HEX}"),
		format!(" \t{SEED_HEX}\r\n\n"),
	] {
		let seed = QuorumSeed::from_file_contents(&contents).unwrap();
		let keys = QuorumKeys::from_seed(seed).unwrap();
		assert_eq!(keys.quorum_key(), expected.quorum_key());
	}

	for bad in [format!("{SEED_HEX}00"), format!("eph-seed-v1:{SEED_HEX}")] {
		assert_eq!(
			QuorumSeed::from_file_contents(&bad).unwrap_err(),
			Error::SeedFile
		);
	}
}

#[test]
fn a_p256_key_id_is_a_quorum_key_id_only_for_the_legacy_loader() {
	let public = qos_p256::P256Pair::generate().unwrap().public_key();
	let p256_id = P256KeyId::from_public_key(&public);
	let quorum_id = QuorumKeyId::try_from(*p256_id.key_id()).unwrap();
	let bytes = public.to_bytes();

	assert_eq!(quorum_key_p256(&quorum_id, &bytes).unwrap().to_bytes(), bytes);
	assert_eq!(
		VerifyingKey::from_pinned(&quorum_id, &bytes).unwrap_err(),
		Error::WrongSuite
	);
	assert_eq!(
		quorum_key_p256(&quorum_id, &bytes[1..]).err(),
		Some(Error::PublicKey)
	);

	let other = qos_p256::P256Pair::generate().unwrap().public_key().to_bytes();
	assert_eq!(quorum_key_p256(&quorum_id, &other).err(), Some(Error::KeyId));

	let ml_dsa = quorum().quorum_key().id();
	assert_eq!(quorum_key_p256(&ml_dsa, &bytes).err(), Some(Error::WrongSuite));
}
