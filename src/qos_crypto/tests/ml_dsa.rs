//! ML-DSA public API and published vectors.
#![cfg(feature = "ml-dsa")]
mod vectors;
use qos_crypto::ml_dsa::{Signature, SigningKey, VerifyingKey};
use vectors::{hex, kat};

#[test]
fn raw_key_and_signature_round_trip() {
	let signing = SigningKey::from_seed(&[7; 32]);
	let public = signing.verifying_key();
	let loaded = VerifyingKey::from_bytes(public.as_bytes()).unwrap();
	assert_eq!(
		loaded.sha256_fingerprint(),
		qos_crypto::sha_256(public.as_bytes())
	);
	let signature = signing.sign(b"message").unwrap();
	let parsed = Signature::from_bytes(signature.as_bytes()).unwrap();
	loaded.verify(b"message", &parsed).unwrap();
	assert!(loaded.verify(b"different", &parsed).is_err());
	assert!(Signature::from_bytes(&[]).is_err());
	assert!(VerifyingKey::from_bytes(&[]).is_err());
}

#[test]
fn ml_dsa_87_keygen_from_seed_matches_acvp_public_keys() {
	for test in kat("ml_dsa_87_keygen") {
		let key =
			SigningKey::from_seed(&hex(&test["seed"]).try_into().unwrap());
		assert_eq!(
			key.verifying_key().as_bytes(),
			hex(&test["pk"]),
			"tcId {}",
			test["tcId"]
		);
	}
}

#[test]
fn ml_dsa_87_verify_accepts_exactly_the_valid_wycheproof_signatures() {
	for test in kat("ml_dsa_87_verify") {
		let result =
			VerifyingKey::from_bytes(&hex(&test["pk"])).and_then(|key| {
				let sig = Signature::from_bytes(&hex(&test["sig"]))?;
				key.verify(&hex(&test["msg"]), &sig)
			});
		assert_eq!(
			result.is_ok(),
			test["valid"].as_bool().unwrap(),
			"tcId {} {}",
			test["tcId"],
			test["comment"]
		);
	}
}
