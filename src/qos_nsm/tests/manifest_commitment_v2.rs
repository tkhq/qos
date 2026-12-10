//! v2 setup and live PCR commitments.

use qos_nsm::nitro::{LiveV2, SetupV2, expected_manifest_commitment_pcr};
use sha2::{Digest as _, Sha384};

const MANIFEST_HASH: [u8; 32] = [1; 32];
const AUTH_KEY_ID: &[u8] =
	b"ml-dsa-87:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn independent_pcr(domain: &str, value: &[u8]) -> Vec<u8> {
	let preimage = format!(
		r#"{{"domain":"{domain}","ephemeralPublicKey":"{}","manifestHash":"{}"}}"#,
		qos_hex::encode(value),
		qos_hex::encode(&MANIFEST_HASH),
	);
	let commitment = Sha384::digest(preimage.as_bytes());
	Sha384::new()
		.chain_update([0u8; 48])
		.chain_update(commitment)
		.finalize()
		.to_vec()
}

#[test]
fn v2_commitments_use_the_v2_domains() {
	assert_eq!(
		expected_manifest_commitment_pcr::<SetupV2>(
			&MANIFEST_HASH,
			AUTH_KEY_ID
		)
		.unwrap()
		.to_vec(),
		independent_pcr("qos-setup-manifest-pcr-commitment-v2", AUTH_KEY_ID)
	);
	assert_eq!(
		expected_manifest_commitment_pcr::<LiveV2>(&MANIFEST_HASH, AUTH_KEY_ID)
			.unwrap()
			.to_vec(),
		independent_pcr("qos-live-manifest-pcr-commitment-v2", AUTH_KEY_ID)
	);
}
