//! v2 setup and live PCR commitments.

use qos_key_set::{
	CommitmentDomain, EphemeralKeyIds, EphemeralKeys, legacy::P256Public,
	pcr_commitment_v2, seed::EphemeralSeed,
};
use qos_nsm::nitro::{
	AttestError, LiveV2, ManifestCommitmentKind, SetupV2,
	expected_manifest_commitment_pcr,
};
use sha2::{Digest as _, Sha384};

const MANIFEST_HASH: [u8; 32] = [1; 32];

fn auth_key() -> EphemeralKeys {
	let seed = format!("eph-seed-v1:{}", qos_hex::encode(&[7; 32]));
	EphemeralKeys::from_seed(EphemeralSeed::from_file_contents(&seed).unwrap())
		.unwrap()
}

/// A P-256 key, the ids record of it and `auth`, and the committed value.
fn committed(
	p256: &qos_p256::P256Pair,
	auth: &EphemeralKeys,
) -> (EphemeralKeyIds, Vec<u8>) {
	let public = p256.public_key();
	let ids = EphemeralKeyIds::new(
		P256Public::from(public.clone()).id(),
		Some(auth.auth_key().id()),
	);
	let mut value = public.to_bytes();
	value.extend(ids.to_cbor());
	(ids, value)
}

fn expected<K: ManifestCommitmentKind>(
	value: &[u8],
) -> Result<Vec<u8>, AttestError> {
	expected_manifest_commitment_pcr::<K>(&MANIFEST_HASH, value)
		.map(|pcr| pcr.to_vec())
}

#[test]
fn v2_commitments_hash_the_pcr_commitment_record_of_the_key_ids() {
	let p256 = qos_p256::P256Pair::generate().unwrap();
	let (ids, value) = committed(&p256, &auth_key());
	for (domain, pcr) in [
		(CommitmentDomain::Setup, expected::<SetupV2>(&value)),
		(CommitmentDomain::Live, expected::<LiveV2>(&value)),
	] {
		let commitment = pcr_commitment_v2(domain, &MANIFEST_HASH, &ids);
		let independent = Sha384::new()
			.chain_update([0u8; 48])
			.chain_update(commitment)
			.finalize()
			.to_vec();
		assert_eq!(pcr.unwrap(), independent, "{domain:?}");
	}
	assert_ne!(
		expected::<SetupV2>(&value).unwrap(),
		expected::<LiveV2>(&value).unwrap()
	);
}

#[test]
fn v2_commitments_refuse_ids_of_another_p256_key() {
	let auth = auth_key();
	let (_, value) = committed(&qos_p256::P256Pair::generate().unwrap(), &auth);
	let (_, other) = committed(&qos_p256::P256Pair::generate().unwrap(), &auth);
	let mut mixed = value[..130].to_vec();
	mixed.extend(&other[130..]);
	for value in [mixed, value[..130].to_vec(), b"ml-dsa-87:AAAA".to_vec()] {
		assert!(matches!(
			expected::<SetupV2>(&value),
			Err(AttestError::InvalidPubKey)
		));
	}
}
