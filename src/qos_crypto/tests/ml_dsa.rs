//! ML-DSA public API and published vectors.
#![cfg(feature = "ml-dsa")]
mod vectors;
use qos_crypto::ml_dsa::{Signature, SigningKey, VerifyingKey};
use vectors::{hex, kat};

#[test]
fn signing_key_debug_redacts_the_secret() {
	assert_eq!(
		format!("{:?}", SigningKey::from_seed(&[7; 32])),
		"SigningKey(..)"
	);
}

#[test]
fn ml_dsa_87_keygen_from_seed_matches_acvp_public_keys() {
	for test in kat("ml_dsa_87_keygen") {
		let key =
			SigningKey::from_seed(&hex(&test["seed"]).try_into().unwrap());
		assert_eq!(
			key.verifying_key().to_bytes().as_slice(),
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
