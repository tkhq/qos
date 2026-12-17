//! Cross-check the key-set wire format and Nitro commitment domains.

use qos_key_set::{EphemeralKeyId, TypedKeyId};
use qos_nsm::nitro::{
	AuthCommitmentKind, LiveAuth, ManifestCommitmentKind, SetupAuth,
	auth_pcr_commitment, expected_auth_commitment_pcr,
};
use serde_json::Value;
use sha2::{Digest, Sha384};

fn vectors() -> Value {
	serde_json::from_str(include_str!("../../qos_key_set/vectors.json"))
		.unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
	qos_encoding::hex::decode(value.as_str().unwrap()).unwrap()
}

fn text(value: &Value) -> &str {
	value.as_str().unwrap()
}

fn check_pcr_commitment<K: AuthCommitmentKind>(
	d: &Value,
	manifest_hash: &[u8],
	key_id: &EphemeralKeyId,
) {
	assert_eq!(text(&d["domain"]), K::DOMAIN);
	let commitment = auth_pcr_commitment::<K>(manifest_hash, key_id);
	assert_eq!(
		Sha384::digest(text(&d["input"]).as_bytes())[..],
		commitment[..]
	);
	assert_eq!(commitment[..], hex(&d["commitment"]));
	let pcr = expected_auth_commitment_pcr::<K>(manifest_hash, key_id).unwrap();
	assert_eq!(pcr[..], hex(&d["pcr"]));
}

#[test]
fn the_spec_pcr_commitments_reproduce_for_both_auth_domains() {
	let v = &vectors()["pcr_commitment"];
	let cbor = hex(&v["ephemeral_key_id"]);
	assert_eq!(SetupAuth::PCR_INDEX, 19);
	assert_eq!(LiveAuth::PCR_INDEX, 20);
	let key_id = EphemeralKeyId::from_cbor(&cbor).unwrap();
	assert_eq!(key_id.to_cbor(), cbor);
	let manifest_hash = hex(&v["manifest_hash"]);
	check_pcr_commitment::<SetupAuth>(&v["setup"], &manifest_hash, &key_id);
	check_pcr_commitment::<LiveAuth>(&v["live"], &manifest_hash, &key_id);
}
