//! Cross-check the key-set wire format and Nitro commitment domains.

use qos_key_set::EphemeralKeyIds;
use qos_nsm::nitro::{
	LiveV2, ManifestCommitmentKind, SetupV2, expected_manifest_commitment_pcr,
	manifest_pcr_commitment,
};
use serde_json::Value;
use sha2::{Digest, Sha384};

fn vectors() -> Value {
	serde_json::from_str(include_str!("../../qos_key_set/vectors.json"))
		.unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
	qos_hex::decode(value.as_str().unwrap()).unwrap()
}

fn text(value: &Value) -> &str {
	value.as_str().unwrap()
}

fn check_pcr_commitment<K: ManifestCommitmentKind>(
	d: &Value,
	manifest_hash: &[u8],
	public_key: &[u8],
) {
	assert_eq!(text(&d["domain"]), K::DOMAIN);
	let commitment =
		manifest_pcr_commitment::<K>(manifest_hash, public_key).unwrap();
	assert_eq!(
		Sha384::digest(text(&d["input"]).as_bytes())[..],
		commitment[..]
	);
	assert_eq!(commitment[..], hex(&d["commitment"]));
	let pcr = expected_manifest_commitment_pcr::<K>(manifest_hash, public_key)
		.unwrap();
	assert_eq!(pcr[..], hex(&d["pcr"]));
}

#[test]
fn the_spec_pcr_commitments_reproduce_for_both_domains_after_the_p256_key() {
	let v = &vectors()["pcr_commitment"];
	let key_ids = hex(&v["ephemeral_key_ids"]);
	assert_eq!(key_ids.len(), 90);
	assert_eq!(
		EphemeralKeyIds::from_cbor(&key_ids).unwrap().to_cbor(),
		key_ids
	);
	let manifest_hash = hex(&v["manifest_hash"]);
	let p256 = hex(&vectors()["p256_key_id"]["public_key"]);
	assert_eq!(p256.len(), 130);
	assert!(
		manifest_pcr_commitment::<SetupV2>(&manifest_hash, &key_ids).is_err()
	);
	let public_key = [p256, key_ids].concat();
	check_pcr_commitment::<SetupV2>(&v["setup"], &manifest_hash, &public_key);
	check_pcr_commitment::<LiveV2>(&v["live"], &manifest_hash, &public_key);
}
