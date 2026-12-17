//! Separate setup and live auth key commitments.

use qos_nsm::nitro::{
	LiveAuth, ManifestCommitmentKind, SetupAuth, expected_auth_commitment_pcr,
};
use sha2::{Digest as _, Sha384};

const MANIFEST_HASH: [u8; 32] = [1; 32];
// CBOR ephemeral key ID record.
const KEY_ID: &str = "a30002013831025820a1ad93f6046bca8fe3d09923824571137c4ab79696b234ba6d073fb2adbf66c4";

#[test]
fn auth_commitments_hash_only_the_auth_id_and_manifest() {
	let value = qos_hex::decode(KEY_ID).unwrap();
	assert_eq!(SetupAuth::PCR_INDEX, 19);
	assert_eq!(LiveAuth::PCR_INDEX, 20);
	for (domain, pcr) in [
		(
			"qos-setup-auth-key-pcr-commitment-v1",
			expected_auth_commitment_pcr::<SetupAuth>(&MANIFEST_HASH, &value),
		),
		(
			"qos-live-auth-key-pcr-commitment-v1",
			expected_auth_commitment_pcr::<LiveAuth>(&MANIFEST_HASH, &value),
		),
	] {
		let preimage = format!(
			r#"{{"domain":"{domain}","ephemeralKeyId":"{KEY_ID}","manifestHash":"{}"}}"#,
			qos_hex::encode(&MANIFEST_HASH),
		);
		let independent = Sha384::new()
			.chain_update([0u8; 48])
			.chain_update(Sha384::digest(preimage))
			.finalize()
			.to_vec();
		assert_eq!(pcr.unwrap().as_slice(), independent, "{domain}");
	}
}
