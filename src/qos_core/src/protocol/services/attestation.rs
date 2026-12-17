use std::{collections::BTreeSet, ops::Deref as _};

use qos_nsm::{
	NsmProvider,
	nitro::{self, ManifestCommitmentKind, PcrCommitment},
	types::{NsmDigest, NsmRequest, NsmResponse},
};

use crate::protocol::{
	ProtocolError, ProtocolState,
	services::app_keys::{AppPublicKey, app_keys_commitment},
	services::boot::{
		VersionedManifestEnvelope, encode_auth_key, ephemeral_commitment,
	},
};

pub(in crate::protocol) fn current_attestation_doc(
	state: &mut ProtocolState,
) -> Result<
	(NsmResponse, Option<String>, VersionedManifestEnvelope),
	ProtocolError,
> {
	attestation_doc_with_nonce(state, None)
}

/// An attestation document whose `nonce` commits to the app public keys, with
/// those keys.
pub(in crate::protocol) fn app_keys_attestation_doc(
	state: &mut ProtocolState,
) -> Result<(NsmResponse, Vec<AppPublicKey>), ProtocolError> {
	let keys = state.app_public_keys.clone().ok_or(ProtocolError::NoAppKeys)?;
	let manifest_hash = state.handles.get_manifest_envelope()?.manifest_hash();
	let nonce = app_keys_commitment(&manifest_hash, &keys).to_vec();
	let (nsm_response, _, _) = attestation_doc_with_nonce(state, Some(nonce))?;
	Ok((nsm_response, keys))
}

fn attestation_doc_with_nonce(
	state: &mut ProtocolState,
	nonce: Option<Vec<u8>>,
) -> Result<
	(NsmResponse, Option<String>, VersionedManifestEnvelope),
	ProtocolError,
> {
	let manifest_envelope = state.handles.get_manifest_envelope()?;
	let (ephemeral_public_key, ephemeral_auth_key) =
		if let Some(setup) = &state.setup_keys {
			(
				setup.commitment(),
				setup.auth().map(|keys| encode_auth_key(keys.auth_key())),
			)
		} else {
			let p256 = state.handles.get_ephemeral_key()?.public_key();
			let keys =
				matches!(manifest_envelope, VersionedManifestEnvelope::V3(_))
					.then(|| state.handles.get_ephemeral_keys())
					.transpose()?;
			let auth = keys.as_ref().map(qos_key_set::EphemeralKeys::auth_key);
			(ephemeral_commitment(Some(&p256), auth), auth.map(encode_auth_key))
		};

	let nsm_response = get_post_boot_attestation_doc(
		&*state.attestor,
		ephemeral_public_key,
		manifest_envelope.manifest_hash().to_vec(),
		nonce,
	);
	Ok((nsm_response, ephemeral_auth_key, manifest_envelope))
}

pub(super) fn get_post_boot_attestation_doc(
	attestor: &dyn NsmProvider,
	ephemeral_public_key: Vec<u8>,
	manifest_hash: Vec<u8>,
	nonce: Option<Vec<u8>>,
) -> NsmResponse {
	let request = NsmRequest::Attestation {
		user_data: Some(manifest_hash),
		nonce,
		public_key: Some(ephemeral_public_key),
	};

	attestor.nsm_process_request(request)
}

pub(in crate::protocol::services) fn lock_manifest_commitment_pcr_bank(
	attestor: &dyn NsmProvider,
	manifest_hash: &[u8],
	setup_ephemeral_public_key: &[u8],
	live_ephemeral_public_key: &[u8],
	setup_auth_id: Option<&[u8]>,
	live_auth_id: Option<&[u8]>,
) -> Result<(), ProtocolError> {
	let (max_pcrs, locked_pcrs, digest) = describe_nsm(attestor)?;
	if digest != NsmDigest::SHA384 {
		return Err(attest_error(format!(
			"expected NSM PCR digest SHA384, got {digest:?}"
		)));
	}
	if max_pcrs < nitro::ATTESTABLE_PCR_COUNT {
		return Err(attest_error(format!(
			"NSM max_pcrs {max_pcrs} does not cover attestable PCR range 0..{}",
			nitro::ATTESTABLE_PCR_COUNT
		)));
	}

	let expected_setup_pcr = if setup_ephemeral_public_key.is_empty() {
		Ok(nitro::MANIFEST_COMMITMENT_INITIAL_PCR)
	} else {
		let commitment = nitro::manifest_pcr_commitment::<nitro::Setup>(
			manifest_hash,
			setup_ephemeral_public_key,
		);

		extend_commitment_pcr(attestor, max_pcrs, &locked_pcrs, &commitment)
	}?;

	let expected_live_pcr = {
		let commitment = nitro::manifest_pcr_commitment::<nitro::Live>(
			manifest_hash,
			live_ephemeral_public_key,
		);

		extend_commitment_pcr(attestor, max_pcrs, &locked_pcrs, &commitment)
	}?;

	let setup_auth = setup_auth_id
		.map(|id| {
			extend_commitment_pcr(
				attestor,
				max_pcrs,
				&locked_pcrs,
				&nitro::auth_pcr_commitment::<nitro::SetupAuth>(
					manifest_hash,
					id,
				),
			)
		})
		.transpose()?;
	let live_auth = live_auth_id
		.map(|id| {
			extend_commitment_pcr(
				attestor,
				max_pcrs,
				&locked_pcrs,
				&nitro::auth_pcr_commitment::<nitro::LiveAuth>(
					manifest_hash,
					id,
				),
			)
		})
		.transpose()?;
	let manifest_only_commitment =
		nitro::manifest_only_pcr_commitment(manifest_hash);
	let expected_manifest_only_pcr = extend_commitment_pcr(
		attestor,
		max_pcrs,
		&locked_pcrs,
		&manifest_only_commitment,
	)?;

	match attestor.nsm_process_request(NsmRequest::LockPCRs { range: max_pcrs })
	{
		NsmResponse::LockPCRs => {}
		response => return Err(unexpected_nsm_response(&response)),
	}

	let (post_lock_max_pcrs, post_lock_locked_pcrs, _) =
		describe_nsm(attestor)?;
	if post_lock_max_pcrs != max_pcrs {
		return Err(attest_error(format!(
			"NSM max_pcrs changed from {max_pcrs} to {post_lock_max_pcrs}"
		)));
	}
	require_all_pcrs_locked(max_pcrs, &post_lock_locked_pcrs)?;

	verify_locked_commitment_pcr::<nitro::Setup>(
		attestor,
		&expected_setup_pcr,
	)?;
	verify_locked_commitment_pcr::<nitro::Live>(attestor, &expected_live_pcr)?;
	if let Some(setup) = setup_auth {
		verify_locked_commitment_pcr::<nitro::SetupAuth>(attestor, &setup)?;
	}
	if let Some(live) = live_auth {
		verify_locked_commitment_pcr::<nitro::LiveAuth>(attestor, &live)?;
	}
	verify_locked_commitment_pcr::<nitro::ManifestOnly>(
		attestor,
		&expected_manifest_only_pcr,
	)?;

	Ok(())
}

fn extend_commitment_pcr<K: ManifestCommitmentKind>(
	attestor: &dyn NsmProvider,
	max_pcrs: u16,
	locked_pcrs: &BTreeSet<u16>,
	commitment: &PcrCommitment<K>,
) -> Result<[u8; nitro::PCR_SHA384_LEN], ProtocolError> {
	let pcr_index = commitment.pcr_index();

	if pcr_index >= max_pcrs {
		return Err(attest_error(format!(
			"PCR{pcr_index} is not supported by NSM max_pcrs {max_pcrs}"
		)));
	}

	if locked_pcrs.contains(&pcr_index) {
		return Err(attest_error(format!("PCR{pcr_index} is already locked")));
	}

	let (pcr_locked, initial_pcr) = describe_pcr(attestor, pcr_index)?;
	if pcr_locked {
		return Err(attest_error(format!(
			"PCR{pcr_index} is read-only before QOS extends it"
		)));
	}
	if initial_pcr.as_slice() != nitro::MANIFEST_COMMITMENT_INITIAL_PCR {
		return Err(attest_error(format!(
			"PCR{pcr_index} initial value mismatch: expected {}, got {}",
			qos_hex::encode(&nitro::MANIFEST_COMMITMENT_INITIAL_PCR),
			qos_hex::encode(&initial_pcr)
		)));
	}

	let expected_pcr = nitro::pcr_extend_sha384(&initial_pcr, commitment)?;
	match attestor.nsm_process_request(NsmRequest::ExtendPCR {
		index: pcr_index,
		data: commitment.deref().to_vec(),
	}) {
		NsmResponse::ExtendPCR { data }
			if data.as_slice() == expected_pcr.as_slice() => {}
		NsmResponse::ExtendPCR { data } => {
			return Err(attest_error(format!(
				"PCR{pcr_index} ExtendPCR returned unexpected value: expected {}, got {}",
				qos_hex::encode(&expected_pcr),
				qos_hex::encode(&data)
			)));
		}
		response => return Err(unexpected_nsm_response(&response)),
	}

	Ok(expected_pcr)
}

fn verify_locked_commitment_pcr<K: ManifestCommitmentKind>(
	attestor: &dyn NsmProvider,
	expected_pcr: &[u8],
) -> Result<(), ProtocolError> {
	let pcr_index = K::PCR_INDEX;

	let (post_lock, post_lock_pcr) = describe_pcr(attestor, pcr_index)?;
	if !post_lock {
		return Err(attest_error(format!(
			"PCR{pcr_index} is not read-only after LockPCRs"
		)));
	}
	if post_lock_pcr.as_slice() != expected_pcr {
		return Err(attest_error(format!(
			"PCR{pcr_index} post-lock value mismatch: expected {}, got {}",
			qos_hex::encode(expected_pcr),
			qos_hex::encode(&post_lock_pcr)
		)));
	}

	Ok(())
}

fn describe_nsm(
	attestor: &dyn NsmProvider,
) -> Result<(u16, BTreeSet<u16>, NsmDigest), ProtocolError> {
	match attestor.nsm_process_request(NsmRequest::DescribeNSM) {
		NsmResponse::DescribeNSM { max_pcrs, locked_pcrs, digest, .. } => {
			Ok((max_pcrs, locked_pcrs, digest))
		}
		response => Err(unexpected_nsm_response(&response)),
	}
}

fn describe_pcr(
	attestor: &dyn NsmProvider,
	index: u16,
) -> Result<(bool, Vec<u8>), ProtocolError> {
	match attestor.nsm_process_request(NsmRequest::DescribePCR { index }) {
		NsmResponse::DescribePCR { lock, data } => Ok((lock, data)),
		response => Err(unexpected_nsm_response(&response)),
	}
}

fn require_all_pcrs_locked(
	max_pcrs: u16,
	locked_pcrs: &BTreeSet<u16>,
) -> Result<(), ProtocolError> {
	for idx in 0..max_pcrs {
		if !locked_pcrs.contains(&idx) {
			return Err(attest_error(format!(
				"PCR{idx} is not locked after LockPCRs"
			)));
		}
	}
	Ok(())
}

fn unexpected_nsm_response(response: &NsmResponse) -> ProtocolError {
	attest_error(format!("unexpected NSM response: {response:?}"))
}

fn attest_error(message: String) -> ProtocolError {
	ProtocolError::QosAttestError(message)
}

#[cfg(test)]
mod tests {
	use qos_nsm::{
		NsmProvider,
		mock::MockNsm,
		nitro::{
			self, LIVE_MANIFEST_COMMITMENT_PCR_INDEX,
			MANIFEST_ONLY_COMMITMENT_PCR_INDEX,
			SETUP_MANIFEST_COMMITMENT_PCR_INDEX,
		},
		types::{NsmRequest, NsmResponse},
	};

	use super::lock_manifest_commitment_pcr_bank;

	fn locked_pcr(attestor: &MockNsm, index: u16) -> Vec<u8> {
		let NsmResponse::DescribePCR { lock, data } =
			attestor.nsm_process_request(NsmRequest::DescribePCR { index })
		else {
			panic!("unexpected DescribePCR response");
		};
		assert!(lock);

		data
	}

	#[test]
	fn lock_manifest_commitment_pcr_bank_locks_all_mock_pcrs() {
		let attestor = MockNsm::new();
		let manifest_hash = [1u8; 32];
		let setup_ephemeral_public_key = [2u8; 65];
		let live_ephemeral_public_key = [3u8; 65];

		lock_manifest_commitment_pcr_bank(
			&attestor,
			&manifest_hash,
			&setup_ephemeral_public_key,
			&live_ephemeral_public_key,
			None,
			None,
		)
		.unwrap();

		let NsmResponse::DescribeNSM { max_pcrs, locked_pcrs, .. } =
			attestor.nsm_process_request(NsmRequest::DescribeNSM)
		else {
			panic!("unexpected DescribeNSM response");
		};
		assert!((0..max_pcrs).all(|idx| locked_pcrs.contains(&idx)));

		let expected = nitro::expected_manifest_commitment_pcr::<nitro::Setup>(
			&manifest_hash,
			&setup_ephemeral_public_key,
		)
		.unwrap();
		assert_eq!(
			locked_pcr(&attestor, SETUP_MANIFEST_COMMITMENT_PCR_INDEX)
				.as_slice(),
			expected.as_slice()
		);

		let expected = nitro::expected_manifest_commitment_pcr::<nitro::Live>(
			&manifest_hash,
			&live_ephemeral_public_key,
		)
		.unwrap();
		assert_eq!(
			locked_pcr(&attestor, LIVE_MANIFEST_COMMITMENT_PCR_INDEX)
				.as_slice(),
			expected.as_slice()
		);

		let expected =
			nitro::expected_manifest_only_commitment_pcr(&manifest_hash)
				.unwrap();
		assert_eq!(
			locked_pcr(&attestor, MANIFEST_ONLY_COMMITMENT_PCR_INDEX)
				.as_slice(),
			expected.as_slice()
		);
	}

	#[test]
	fn lock_manifest_commitment_pcr_bank_pcr18_survives_a_key_rotation() {
		let manifest_hash = [1u8; 32];

		let first = MockNsm::new();
		lock_manifest_commitment_pcr_bank(
			&first,
			&manifest_hash,
			&[2u8; 65],
			&[3u8; 65],
			None,
			None,
		)
		.unwrap();

		let second = MockNsm::new();
		lock_manifest_commitment_pcr_bank(
			&second,
			&manifest_hash,
			&[4u8; 65],
			&[5u8; 65],
			None,
			None,
		)
		.unwrap();

		assert_eq!(
			locked_pcr(&first, MANIFEST_ONLY_COMMITMENT_PCR_INDEX),
			locked_pcr(&second, MANIFEST_ONLY_COMMITMENT_PCR_INDEX)
		);
		assert_ne!(
			locked_pcr(&first, SETUP_MANIFEST_COMMITMENT_PCR_INDEX),
			locked_pcr(&second, SETUP_MANIFEST_COMMITMENT_PCR_INDEX)
		);
		assert_ne!(
			locked_pcr(&first, LIVE_MANIFEST_COMMITMENT_PCR_INDEX),
			locked_pcr(&second, LIVE_MANIFEST_COMMITMENT_PCR_INDEX)
		);
	}
}
