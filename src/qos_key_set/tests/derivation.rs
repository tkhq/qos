//! HKDF-SHA512 derivation.

use qos_key_set::derive::{Label, derive};
use serde_json::Value;

fn vectors() -> Value {
	serde_json::from_str(include_str!("../vectors.json")).unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
	qos_hex::decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn spec_derivation_vectors_reproduce() {
	let v = &vectors()["derivation"];
	let seed: [u8; 32] = hex(&v["seed"]).try_into().unwrap();
	let outputs = v["outputs"].as_array().unwrap();
	assert_eq!(outputs.len(), Label::ALL.len());
	for (label, output) in Label::ALL.into_iter().zip(outputs) {
		assert_eq!(
			label.as_bytes(),
			output["label"].as_str().unwrap().as_bytes()
		);
		assert_eq!(
			derive(&seed, label).unwrap().to_vec(),
			hex(&output["output"])
		);
	}
}

#[test]
fn labels_are_distinct_and_never_a_qos_p256_path() {
	let p256 = [
		qos_p256::P256_SIGN_DERIVE_PATH,
		qos_p256::P256_ENCRYPT_DERIVE_PATH,
		qos_p256::AES_GCM_256_PATH,
	];
	for (i, label) in Label::ALL.into_iter().enumerate() {
		assert!(!p256.contains(&label.as_bytes()), "{label:?}");
		assert!(
			Label::ALL[i + 1..]
				.iter()
				.all(|other| other.as_bytes() != label.as_bytes())
		);
	}
}
