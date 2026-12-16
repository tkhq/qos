//! Separate setup and live auth key commitments.

use qos_key_set::{EphemeralKeys, TypedKeyId, seed::EphemeralSeed};
use qos_nsm::nitro::{
	LiveAuth, ManifestCommitmentKind, SetupAuth,
	expected_manifest_commitment_pcr,
};
use sha2::{Digest as _, Sha384};

const MANIFEST_HASH: [u8; 32] = [1; 32];

fn auth_key() -> EphemeralKeys {
	let seed = format!("eph-seed-v1:{}", qos_hex::encode(&[7; 32]));
	EphemeralKeys::from_seed(EphemeralSeed::from_file_contents(&seed).unwrap())
		.unwrap()
}

#[test]
fn auth_commitments_hash_only_the_auth_id_and_manifest() {
	let value = auth_key().auth_key().id().to_cbor();
	assert_eq!(SetupAuth::PCR_INDEX, 19);
	assert_eq!(LiveAuth::PCR_INDEX, 20);
	for (domain, pcr) in [
		(
			"qos-setup-auth-key-pcr-commitment-v1",
			expected_manifest_commitment_pcr::<SetupAuth>(
				&MANIFEST_HASH,
				&value,
			),
		),
		(
			"qos-live-auth-key-pcr-commitment-v1",
			expected_manifest_commitment_pcr::<LiveAuth>(
				&MANIFEST_HASH,
				&value,
			),
		),
	] {
		let preimage = format!(
			r#"{{"domain":"{domain}","ephemeralPublicKey":"{}","manifestHash":"{}"}}"#,
			qos_hex::encode(&value),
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
