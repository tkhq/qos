//! Cross-check the key-set wire format and Nitro commitment domains.

use qos_key_set::{EphemeralKeyId, TypedKeyId};
use qos_nsm::nitro::{
	AuthCommitmentKind, LiveAuth, SetupAuth, auth_pcr_commitment,
	expected_auth_commitment_pcr,
};
#[path = "../../qos_key_set/tests/vectors/mod.rs"]
mod vectors;

use serde_json::Value;
use sha2::{Digest, Sha384};
use vectors::{VECTORS, hex};

fn check_pcr_commitment<K: AuthCommitmentKind>(
	d: &Value,
	manifest_hash: &[u8],
	key_id: &EphemeralKeyId,
) {
	assert_eq!(d["domain"], K::DOMAIN);
	let commitment = auth_pcr_commitment::<K>(manifest_hash, key_id);
	assert_eq!(
		Sha384::digest(d["input"].as_str().unwrap())[..],
		commitment[..]
	);
	assert_eq!(commitment[..], hex(&d["commitment"]));
	let pcr = expected_auth_commitment_pcr::<K>(manifest_hash, key_id).unwrap();
	assert_eq!(pcr[..], hex(&d["pcr"]));
}

#[test]
fn the_spec_pcr_commitments_reproduce_for_both_auth_domains() {
	let v = &VECTORS["pcr_commitment"];
	let key_id =
		EphemeralKeyId::from_cbor(&hex(&v["ephemeral_key_id"])).unwrap();
	let manifest_hash = hex(&v["manifest_hash"]);
	check_pcr_commitment::<SetupAuth>(&v["setup"], &manifest_hash, &key_id);
	check_pcr_commitment::<LiveAuth>(&v["live"], &manifest_hash, &key_id);
}
