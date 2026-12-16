//! Cross-check the key-set wire format and Nitro commitment domains.

use qos_key_set::{EphemeralKeyId, TypedKeyId};
use qos_nsm::nitro::{
	LiveAuth, ManifestCommitmentKind, SetupAuth,
	expected_manifest_commitment_pcr, manifest_pcr_commitment,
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
	let commitment = manifest_pcr_commitment::<K>(manifest_hash, public_key);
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
fn the_spec_pcr_commitments_reproduce_for_both_auth_domains() {
	let v = &vectors()["pcr_commitment"];
	let key_id = hex(&v["ephemeral_key_id"]);
	assert_eq!(SetupAuth::PCR_INDEX, 19);
	assert_eq!(LiveAuth::PCR_INDEX, 20);
	assert_eq!(EphemeralKeyId::from_cbor(&key_id).unwrap().to_cbor(), key_id);
	let manifest_hash = hex(&v["manifest_hash"]);
	check_pcr_commitment::<SetupAuth>(&v["setup"], &manifest_hash, &key_id);
	check_pcr_commitment::<LiveAuth>(&v["live"], &manifest_hash, &key_id);
}
