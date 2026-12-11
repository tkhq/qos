//! Legacy `qos_p256` keys and the `Any*` enums that hold a P-256 or an
//! ML-DSA-87 key.

use qos_key_set::{
	EphemeralKeyId, Error, KeyId, OperatorKeyId, QuorumKeyId, QuorumKeys,
	TypedKeyId, base64url,
	legacy::{
		AnyKeyId, AnyVerifyingKey, P256KeyId, P256Public, load_quorum_key_file,
		quorum_key_p256,
	},
	quorum_key,
	role::{Operator, Quorum},
	seed::QuorumSeed,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const SEED_HEX: &str =
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn old_pair() -> qos_p256::P256Pair {
	let mut seed = Zeroizing::new([0u8; 32]);
	qos_hex::decode_to_buf(SEED_HEX, &mut *seed).unwrap();
	qos_p256::P256Pair::from_master_seed(&seed).unwrap()
}

fn quorum_keys() -> QuorumKeys {
	QuorumKeys::from_seed(QuorumSeed::from_file_contents(SEED_HEX).unwrap())
		.unwrap()
}

#[test]
fn a_130_byte_key_parses_as_p256_with_the_sha256_of_its_encoding_as_id() {
	let old = old_pair();
	let bytes = old.public_key().to_bytes();
	assert_eq!(bytes.len(), 130);
	let key = P256Public::from_bytes(&bytes).unwrap();
	assert_eq!(key.to_bytes(), bytes);
	let id = key.id().to_string();
	assert_eq!(
		id,
		format!("p256:{}", base64url::encode(&Sha256::digest(&bytes)))
	);
	assert_eq!(id.len(), 48);
	assert_eq!(id.parse::<P256KeyId>(), Ok(key.id()));
	assert_eq!(
		AnyVerifyingKey::<Operator>::P256(key).id(),
		AnyKeyId::<Operator>::P256(id.parse().unwrap())
	);
	for bad in [&bytes[..129], &[bytes.as_slice(), &[4]].concat(), &[0; 130]] {
		assert_eq!(P256Public::from_bytes(bad).unwrap_err(), Error::PublicKey);
	}
}

#[test]
fn a_legacy_p256_key_verifies_old_signatures_only() {
	let old = old_pair();
	let key = P256Public::from_bytes(&old.public_key().to_bytes()).unwrap();
	let signature = old.sign(b"old manifest").unwrap();
	assert_eq!(key.verify(b"old manifest", &signature), Ok(()));
	assert_eq!(key.verify(b"new manifest", &signature), Err(Error::Signature));
}

#[test]
fn any_key_id_holds_a_p256_or_an_ml_dsa_87_id_of_its_role() {
	let quorum = quorum_keys();
	let ml_dsa = quorum.quorum_key().id().to_string();
	let p256 = P256Public::from_bytes(&old_pair().public_key().to_bytes())
		.unwrap()
		.id()
		.to_string();
	assert_eq!(
		ml_dsa.parse::<AnyKeyId<Quorum>>(),
		Ok(AnyKeyId::MlDsa87(quorum.quorum_key().id()))
	);
	assert_eq!(
		AnyVerifyingKey::MlDsa87(quorum.quorum_key().clone()).id(),
		AnyKeyId::MlDsa87(quorum.quorum_key().id())
	);
	assert!(matches!(p256.parse::<AnyKeyId<Quorum>>(), Ok(AnyKeyId::P256(_))));
	for id in [&ml_dsa, &p256] {
		assert_eq!(&id.parse::<AnyKeyId<Quorum>>().unwrap().to_string(), id);
	}
	let digest = ml_dsa.split_once(':').unwrap().1;
	assert_eq!(
		format!("ml-kem-1024:{digest}").parse::<AnyKeyId<Quorum>>(),
		Err(Error::KeyId)
	);
}

#[test]
fn the_quorum_key_file_loads_as_a_p256_pair_and_quorum_keys_with_unrelated_keys()
 {
	let dir = std::env::temp_dir()
		.join(format!("qos_key_set_legacy_{}", std::process::id()));
	std::fs::create_dir_all(&dir).unwrap();
	let path = dir.join("quorum.secret");
	old_pair().to_hex_file(&path).unwrap();

	let (pair, quorum) = load_quorum_key_file(&path).unwrap();
	let old = old_pair();
	assert_eq!(pair.public_key().to_bytes(), old.public_key().to_bytes());
	let expected = quorum_keys();
	assert_eq!(quorum.quorum_key(), expected.quorum_key());
	assert_ne!(
		pair.public_key().id().key_id().digest(),
		quorum.quorum_key().id().key_id().digest()
	);

	let signature = pair.sign(b"key forward").unwrap();
	assert!(old.public_key().verify(b"key forward", &signature).is_ok());
	let ciphertext = old.public_key().encrypt(b"old share").unwrap();
	assert_eq!(&**pair.decrypt(&ciphertext).unwrap(), b"old share");
	assert_eq!(
		pair.decrypt(b"not a ciphertext").unwrap_err(),
		Error::Decryption
	);

	for legacy_form in [
		SEED_HEX.to_uppercase(),
		format!("0x{SEED_HEX}"),
		format!(" \t{SEED_HEX}\r\n\n"),
	] {
		std::fs::write(&path, &legacy_form).unwrap();
		qos_p256::P256Pair::from_hex_file(&path).unwrap();
		let (pair, quorum) = load_quorum_key_file(&path).unwrap();
		assert_eq!(pair.public_key().to_bytes(), old.public_key().to_bytes());
		assert_eq!(quorum.quorum_key(), expected.quorum_key());
	}
	for bad in [format!("{SEED_HEX}00"), format!("eph-seed-v1:{SEED_HEX}")] {
		std::fs::write(&path, &bad).unwrap();
		assert!(qos_p256::P256Pair::from_hex_file(&path).is_err());
		assert_eq!(load_quorum_key_file(&path).unwrap_err(), Error::SeedFile);
	}
	let out_of_range =
		"00000000000000030000000005938787000000000000000000000000000000a5";
	std::fs::write(&path, out_of_range).unwrap();
	assert!(qos_p256::P256Pair::from_hex_file(&path).is_err());
	assert_eq!(load_quorum_key_file(&path).unwrap_err(), Error::LegacySeed);
	std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_p256_key_id_is_a_quorum_key_id_only_for_the_legacy_loader() {
	let key =
		P256Public::from_bytes(&old_pair().public_key().to_bytes()).unwrap();
	let id: KeyId = *key.id().key_id();
	let quorum_id = QuorumKeyId::try_from(id).unwrap();
	assert_eq!(OperatorKeyId::try_from(id), Err(Error::KeyId));
	assert_eq!(EphemeralKeyId::try_from(id), Err(Error::KeyId));
	assert_eq!(id.to_string().parse::<OperatorKeyId>(), Err(Error::KeyId));
	assert_eq!(P256KeyId::try_from(id), Ok(key.id()));
	let bytes = key.to_bytes();
	assert_eq!(quorum_key_p256(&quorum_id, &bytes).unwrap().to_bytes(), bytes);
	assert_eq!(quorum_key(&quorum_id, &bytes).unwrap_err(), Error::WrongSuite);
	let other = old_pair().public_key().to_bytes();
	let mut other = other.clone();
	other[1] ^= 1;
	assert_eq!(quorum_key_p256(&quorum_id, &other).err(), Some(Error::KeyId));
	let ml_dsa = quorum_keys().quorum_key().id();
	assert_eq!(quorum_key_p256(&ml_dsa, &bytes).err(), Some(Error::WrongSuite));
}
