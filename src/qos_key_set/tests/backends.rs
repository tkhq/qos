//! Backend behaviour: ML-DSA-87 signing, ML-KEM-1024 HPKE and JWK parsing.

use qos_key_set::{
	Error, Jwk, KeyId, base64url,
	hpke::{self, DecapsulationKey},
	ml_dsa::{self, SigningKey},
};
use serde_json::json;
use sha2::{Digest, Sha256};

fn pin(json: &str, name: &str) -> KeyId {
	format!("{name}:{}", base64url::encode(&Sha256::digest(json)))
		.parse()
		.unwrap()
}

#[test]
fn hedged_signatures_differ_and_each_verifies_only_its_message() {
	let key = SigningKey::from_xi(&[7; 32]).unwrap();
	let (a, b) = (key.sign(b"message").unwrap(), key.sign(b"message").unwrap());
	assert_ne!(a, b);
	assert_eq!(a.len(), ml_dsa::SIGNATURE_LEN);
	for sig in [&a, &b] {
		ml_dsa::verify(&key.public_jwk(), b"message", sig).unwrap();
		assert_eq!(
			ml_dsa::verify(&key.public_jwk(), b"messagf", sig),
			Err(Error::Signature)
		);
	}
	let other = SigningKey::from_xi(&[8; 32]).unwrap().public_jwk();
	assert_eq!(ml_dsa::verify(&other, b"message", &a), Err(Error::Signature));
}

#[test]
fn hpke_opens_only_with_the_same_info_and_aad() {
	let key = DecapsulationKey::generate().unwrap();
	let (enc, ciphertext) =
		hpke::seal(&key.public_jwk(), b"info", b"aad", b"secret").unwrap();
	assert_eq!(enc.len(), 1568);
	assert_eq!(ciphertext.len(), b"secret".len() + 16);
	assert_eq!(
		key.open(&enc, b"info", b"aad", &ciphertext).unwrap().as_slice(),
		b"secret"
	);
	assert_eq!(
		key.open(&enc, b"infx", b"aad", &ciphertext),
		Err(Error::Decryption)
	);
	assert_eq!(
		key.open(&enc, b"info", b"aax", &ciphertext),
		Err(Error::Decryption)
	);
	assert_eq!(
		key.open(&enc, b"info", b"aad", &ciphertext[1..]),
		Err(Error::Decryption)
	);
	assert_eq!(
		key.open(&enc[1..], b"info", b"aad", &ciphertext),
		Err(Error::Decryption)
	);
	let other = DecapsulationKey::generate().unwrap();
	assert_eq!(
		other.open(&enc, b"info", b"aad", &ciphertext),
		Err(Error::Decryption)
	);
}

#[test]
fn keys_of_one_suite_are_refused_by_the_other_backend() {
	let signing = SigningKey::from_xi(&[7; 32]).unwrap();
	let kem = DecapsulationKey::generate().unwrap();
	assert_eq!(
		hpke::seal(&signing.public_jwk(), b"", b"", b""),
		Err(Error::WrongSuite)
	);
	assert_eq!(
		ml_dsa::verify(&kem.public_jwk(), b"", &signing.sign(b"").unwrap()),
		Err(Error::WrongSuite)
	);
}

#[test]
fn jwk_parsing_accepts_only_the_canonical_pinned_key() {
	let key = SigningKey::from_xi(&[7; 32]).unwrap().public_jwk();
	let json = key.to_json();
	let id = key.key_id();
	assert_eq!(Jwk::parse(json.as_bytes(), &id).unwrap(), key);
	let public = base64url::encode(key.public_key());
	let short = base64url::encode(&key.public_key()[1..]);
	for (bad, expected) in [
		(
			format!(
				r#"{{"alg":"ML-DSA-87","kid":"x","kty":"AKP","pub":"{public}"}}"#
			),
			Error::PublicKey,
		),
		(
			format!(
				r#"{{"alg":"ML-DSA-87","alg":"ML-DSA-87","kty":"AKP","pub":"{public}"}}"#
			),
			Error::PublicKey,
		),
		(
			format!(r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{public}"}}"#),
			Error::PublicKey,
		),
		(
			format!(r#"{{"alg":"ML-DSA-87","kty":"OKP","pub":"{public}"}}"#),
			Error::PublicKey,
		),
		(
			format!(r#"{{"alg":"ML-DSA-87","kty":"AKP","pub":"{short}"}}"#),
			Error::PublicKey,
		),
		(
			format!(r#"{{"alg":"ML-DSA-87","kty":"AKP","pub":"{public}="}}"#),
			Error::PublicKey,
		),
		(
			format!(
				r#"{{"alg":"QOS-HPKE-ML-KEM-1024","kty":"AKP","pub":"{public}"}}"#
			),
			Error::PublicKey,
		),
	] {
		assert_eq!(
			Jwk::parse(bad.as_bytes(), &pin(&bad, "ml-dsa-87")),
			Err(expected),
			"{bad}"
		);
	}
	let other = SigningKey::from_xi(&[8; 32]).unwrap().public_jwk().key_id();
	assert_eq!(Jwk::parse(json.as_bytes(), &other), Err(Error::KeyId));
	let kem_named = pin(&json, "ml-kem-1024");
	assert_eq!(Jwk::parse(json.as_bytes(), &kem_named), Err(Error::KeyId));
}

#[test]
fn ml_kem_key_failing_the_fips_203_check_is_refused() {
	let bad = qos_json::to_string(&json!({"alg": "QOS-HPKE-ML-KEM-1024", "kty": "AKP", "pub": base64url::encode(&[0xff; 1568])})).unwrap();
	assert_eq!(
		Jwk::parse(bad.as_bytes(), &pin(&bad, "ml-kem-1024")),
		Err(Error::PublicKey)
	);
}
