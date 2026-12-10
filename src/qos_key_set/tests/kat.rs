//! Known-answer vectors from NIST ACVP and Wycheproof.

use qos_key_set::{
	Error, Jwk, KeyId, base64url,
	hpke::DecapsulationKey,
	ml_dsa::{self, SigningKey},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn kat(name: &str) -> Vec<Value> {
	let all: Value =
		serde_json::from_str(include_str!("vectors/kat.json")).unwrap();
	all[name]["tests"].as_array().unwrap().clone()
}

fn hex(value: &Value) -> Vec<u8> {
	qos_hex::decode(value.as_str().unwrap()).unwrap()
}

fn ml_dsa_key(public_key: &[u8]) -> Jwk {
	let json = qos_json::to_string(&json!({"alg": "ML-DSA-87", "kty": "AKP", "pub": base64url::encode(public_key)})).unwrap();
	let id: KeyId =
		format!("ml-dsa-87:{}", base64url::encode(&Sha256::digest(&json)))
			.parse()
			.unwrap();
	Jwk::parse(json.as_bytes(), &id).unwrap()
}

#[test]
fn ml_dsa_87_keygen_from_seed_matches_acvp_public_keys() {
	for test in kat("ml_dsa_87_keygen") {
		let key = SigningKey::from_xi(&hex(&test["seed"]).try_into().unwrap())
			.unwrap();
		assert_eq!(
			key.public_jwk().public_key(),
			hex(&test["pk"]),
			"tcId {}",
			test["tcId"]
		);
	}
}

#[test]
fn ml_dsa_87_verify_accepts_exactly_the_valid_wycheproof_signatures() {
	for test in kat("ml_dsa_87_verify") {
		let result = ml_dsa::verify(
			&ml_dsa_key(&hex(&test["pk"])),
			&hex(&test["msg"]),
			&hex(&test["sig"]),
		);
		let expected = if test["valid"].as_bool().unwrap() {
			Ok(())
		} else {
			Err(Error::Signature)
		};
		assert_eq!(
			result, expected,
			"tcId {} {}",
			test["tcId"], test["comment"]
		);
	}
}

#[test]
fn acvp_ml_kem_1024_decapsulation_key_holds_its_encapsulation_key() {
	for test in kat("ml_kem_1024_keygen") {
		let key = DecapsulationKey::from_bytes(&hex(&test["dk"])).unwrap();
		assert_eq!(
			key.public_jwk().public_key(),
			hex(&test["ek"]),
			"tcId {}",
			test["tcId"]
		);
	}
}

#[test]
fn ml_kem_1024_decapsulation_yields_the_acvp_shared_secrets() {
	for test in kat("ml_kem_1024_decap") {
		let key = DecapsulationKey::from_bytes(&hex(&test["dk"])).unwrap();
		assert_eq!(
			key.decapsulate(&hex(&test["c"])).unwrap().as_slice(),
			hex(&test["k"]),
			"tcId {}",
			test["tcId"]
		);
	}
}
