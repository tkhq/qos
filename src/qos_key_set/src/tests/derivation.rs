//! HKDF-SHA512 derivation.

use super::{hex, vectors};
use crate::derive::{Label, derive};
use std::collections::HashSet;

#[test]
fn derivation_matches_vectors_and_uses_distinct_labels() {
	let v = &vectors()["derivation"];
	let seed: [u8; 32] = hex(&v["seed"]).try_into().unwrap();
	let outputs = v["outputs"].as_array().unwrap();
	assert_eq!(outputs.len(), Label::ALL.len());
	let mut labels = HashSet::from([
		qos_p256::P256_SIGN_DERIVE_PATH,
		qos_p256::P256_ENCRYPT_DERIVE_PATH,
		qos_p256::AES_GCM_256_PATH,
	]);
	for (label, output) in Label::ALL.into_iter().zip(outputs) {
		assert!(labels.insert(label.as_bytes()), "duplicate {label:?}");
		let expected = output["label"].as_str().unwrap();
		assert_eq!(label.as_bytes(), expected.as_bytes());
		assert_eq!(derive(&seed, label).to_vec(), hex(&output["output"]));
	}
}
