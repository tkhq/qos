//! The services involved in the key forwarding flow.

use aws_nitro_enclaves_nsm_api::api::AttestationDoc;
use borsh::{BorshDeserialize, BorshSerialize};
use qos_key_set::{
	Envelope, OneTimeDecryptionKey, Signature, SignedTarget, TypedKeyId as _,
	base64url,
	domain::{KEY_FORWARD, KEY_FORWARD_AUTH},
};
use qos_nsm::{
	nitro::{ManifestAttestationInput, attestation_doc_from_der},
	types::NsmResponse,
};
use qos_p256::{MASTER_SEED_LEN, P256Pair, P256Public, SecretBytes};
use serde::{Deserialize, Serialize};

use crate::protocol::{
	Hash256, ProtocolError, ProtocolState, QosHash,
	services::{
		attestation,
		boot::{
			AnyKeyId, AttestedTargetError, EphemeralKinds, ManifestEnvelopeV3,
			ManifestV3, Transport, VersionedManifest,
			VersionedManifestEnvelope, encode_auth_key,
			encrypt_to_attested_target, manifest::canonical_json_hash,
			put_manifest_and_pivot,
		},
		provision::{
			TARGET_LIFETIME_MS, derives_quorum_key, put_quorum_key, quorum_keys,
		},
	},
};

/// An encrypted quorum key along with a signature over the encrypted payload
/// from the sender.
#[derive(BorshDeserialize, BorshSerialize, Serialize, Deserialize)]
pub struct EncryptedQuorumKey {
	/// The encrypted payload: a quorum key
	#[serde(with = "qos_hex::serde")]
	pub encrypted_quorum_key: Vec<u8>,
	/// Signature over the encrypted quorum key
	#[serde(with = "qos_hex::serde")]
	pub signature: Vec<u8>,
}

pub(in crate::protocol) fn inject_key(
	state: &mut ProtocolState,
	EncryptedQuorumKey { encrypted_quorum_key, signature }: EncryptedQuorumKey,
) -> Result<(), ProtocolError> {
	let manifest_envelope = state.handles.get_manifest_envelope()?;
	let namespace = match &manifest_envelope {
		VersionedManifestEnvelope::V3(envelope) => {
			let pair = open_key_forward(
				state,
				envelope,
				&encrypted_quorum_key,
				&signature,
			)?;
			return put_quorum_key(state, &pair);
		}
		VersionedManifestEnvelope::V2(envelope) => &envelope.manifest.namespace,
		VersionedManifestEnvelope::V1(envelope) => &envelope.manifest.namespace,
		VersionedManifestEnvelope::V0(envelope) => &envelope.manifest.namespace,
	};

	// 1. Verify the signature over the `encrypted_quorum_key` against the
	// Quorum Key specified in the New Manifest.
	let quorum_public = P256Public::from_bytes(&namespace.quorum_key)?;
	quorum_public
		.verify(&encrypted_quorum_key, &signature)
		.map_err(|_| ProtocolError::InvalidEncryptedQuorumKeySignature)?;

	// 2. Decrypt the encrypted Quorum Key in the request with the
	// Ephemeral Key.
	let quorum_master_seed = decrypt_p256(state, &encrypted_quorum_key)?;

	// 3. Check that the decrypted Quorum Key public key matches the one
	// specified in the New Manifest.
	let decrypted_quorum_pair = P256Pair::from_master_seed(&quorum_master_seed)
		.map_err(|_| ProtocolError::InvalidQuorumSecret)?;
	if decrypted_quorum_pair.public_key() != quorum_public {
		return Err(ProtocolError::WrongQuorumKey);
	}

	put_quorum_key(state, &decrypted_quorum_pair)
}

fn decrypt_p256(
	state: &ProtocolState,
	encrypted_quorum_key: &[u8],
) -> Result<SecretBytes<MASTER_SEED_LEN>, ProtocolError> {
	let bytes =
		state.handles.get_ephemeral_key()?.decrypt(encrypted_quorum_key)?;
	master_seed(&bytes)
}

fn master_seed(
	bytes: &[u8],
) -> Result<SecretBytes<MASTER_SEED_LEN>, ProtocolError> {
	SecretBytes::try_from(bytes)
		.map_err(|_| ProtocolError::EncryptedQuorumKeyInvalidLen)
}

/// Verify a v3 key forward against the key table entry of
/// `namespace.quorum_key`, open it with the key its `key_forward_transport`
/// selects, and check that the seed derives that quorum key.
fn open_key_forward(
	state: &mut ProtocolState,
	envelope: &ManifestEnvelopeV3,
	encrypted_quorum_key: &[u8],
	signature: &[u8],
) -> Result<P256Pair, ProtocolError> {
	let quorum_key = envelope.manifest.namespace.quorum_key;
	let table = envelope.key_table()?;
	match quorum_key {
		AnyKeyId::MlDsa87(id) => {
			let signature = Signature::from_cbor(signature).map_err(|_| {
				ProtocolError::InvalidEncryptedQuorumKeySignature
			})?;
			table
				.key(id.key_id())
				.ok_or(qos_key_set::Error::KeyId)
				.and_then(|key| {
					qos_key_set::VerifyingKey::from_pinned(&id, key)
				})
				.and_then(|key| {
					key.verify(
						KEY_FORWARD_AUTH,
						encrypted_quorum_key,
						&signature,
					)
				})
				.map_err(|_| {
					ProtocolError::InvalidEncryptedQuorumKeySignature
				})?;
		}
		AnyKeyId::P256(id) => {
			let public = table
				.key(id.key_id())
				.and_then(|key| P256Public::from_bytes(key).ok())
				.ok_or(ProtocolError::InvalidKeyTable)?;
			public.verify(encrypted_quorum_key, signature).map_err(|_| {
				ProtocolError::InvalidEncryptedQuorumKeySignature
			})?;
		}
	}

	let quorum_master_seed = match envelope.manifest.key_forward_transport {
		Transport::P256 {} => decrypt_p256(state, encrypted_quorum_key)?,
		Transport::MlKem1024P384 {} => {
			let envelope = Envelope::from_cbor(encrypted_quorum_key)
				.map_err(|_| ProtocolError::DecryptionFailed)?;
			let target = state
				.key_forward_target
				.take()
				.ok_or(ProtocolError::NoKeyForwardTarget)?;
			let bytes = target
				.key
				.decrypt(&envelope)
				.map_err(|_| ProtocolError::DecryptionFailed)?;
			master_seed(&bytes)?
		}
	};

	let pair = P256Pair::from_master_seed(&quorum_master_seed)
		.map_err(|_| ProtocolError::InvalidQuorumSecret)?;
	if !derives_quorum_key(&pair, quorum_key)? {
		return Err(ProtocolError::WrongQuorumKey);
	}
	Ok(pair)
}

/// A boot key forward's attestation and, when the boot makes an auth key,
/// that key with the key-forward target issued, if any.
pub(in crate::protocol) type BootKeyForward =
	(NsmResponse, Option<(String, Option<String>)>);

pub(in crate::protocol) fn boot_key_forward(
	state: &mut ProtocolState,
	manifest_envelope: impl Into<VersionedManifestEnvelope>,
	pivot: &[u8],
) -> Result<BootKeyForward, ProtocolError> {
	let manifest_envelope = manifest_envelope.into();
	let (nsm_response, auth, manifest_hash) =
		put_manifest_and_pivot(state, &manifest_envelope, pivot)?;
	let ephemeral_auth_key =
		auth.as_ref().map(|keys| encode_auth_key(keys.auth_key()));
	let target = if manifest_envelope.transports().1
		== (Transport::MlKem1024P384 {})
		&& let Some(auth) = auth
	{
		let (key, target) = auth
			.new_target(KEY_FORWARD, &manifest_hash)
			.map_err(|_| ProtocolError::KeySetCrypto)?;
		let target = base64url::encode(&target.to_cbor());
		state.key_forward_target = Some(KeyForwardTarget {
			key,
			target: target.clone(),
			expires_at_ms: state
				.attestor
				.timestamp_ms()?
				.saturating_add(TARGET_LIFETIME_MS),
		});
		Some(target)
	} else {
		None
	};
	Ok((nsm_response, ephemeral_auth_key.map(|auth_key| (auth_key, target))))
}

/// The one-time key-forward target a boot issued: its key and the signed
/// target as sent.
pub(crate) struct KeyForwardTarget {
	key: OneTimeDecryptionKey,
	target: String,
	expires_at_ms: u64,
}

impl KeyForwardTarget {
	pub(in crate::protocol) fn usable_at(&self, now_ms: u64) -> bool {
		now_ms < self.expires_at_ms
	}
}

/// Answer a boot key forward request sent again with the envelope the
/// enclave booted with, after its response was lost: a fresh attestation
/// document of the same setup keys and the same target, if still unused and
/// unexpired.
pub(in crate::protocol) fn retry_boot_key_forward(
	state: &mut ProtocolState,
	manifest_envelope: &VersionedManifestEnvelope,
) -> Result<BootKeyForward, ProtocolError> {
	if state.handles.get_manifest_envelope()? != *manifest_envelope {
		return Err(ProtocolError::KeyForwardBootMismatch);
	}
	let (nsm_response, ephemeral_auth_key, _) =
		attestation::live_attestation_doc(state)?;
	let auth_key_and_target = ephemeral_auth_key.map(|auth_key| {
		let target = state
			.key_forward_target
			.as_ref()
			.map(|target| target.target.clone());
		(auth_key, target)
	});
	Ok((nsm_response, auth_key_and_target))
}

pub(in crate::protocol) fn export_key(
	state: &mut ProtocolState,
	new_manifest_envelope: impl Into<VersionedManifestEnvelope>,
	cose_sign1_attestation_document: &[u8],
	auth_key_and_target: Option<(&str, &str)>,
) -> Result<EncryptedQuorumKey, ProtocolError> {
	let new_manifest_envelope = new_manifest_envelope.into();
	// 1. Check the basic validity of the attestation doc (cert chain etc).
	// Ensures that the attestation document is actually from an AWS controlled
	// NSM module and the document's timestamp was recent.
	let attestation_doc = verify_and_extract_attestation_doc_from_der(
		cose_sign1_attestation_document,
		&*state.attestor,
	)?;

	export_key_internal(
		state,
		new_manifest_envelope,
		&attestation_doc,
		auth_key_and_target,
	)
}

// Primary logic of `export_key` pulled out so it can be unit tested.
fn export_key_internal(
	state: &mut ProtocolState,
	new_manifest_envelope: impl Into<VersionedManifestEnvelope>,
	attestation_doc: &AttestationDoc,
	auth_key_and_target: Option<(&str, &str)>,
) -> Result<EncryptedQuorumKey, ProtocolError> {
	let new_manifest_envelope = new_manifest_envelope.into();
	let old_manifest_envelope = state.handles.get_manifest_envelope()?;
	let v3_quorum_key = match &new_manifest_envelope {
		VersionedManifestEnvelope::V3(envelope) => {
			Some(envelope.manifest.namespace.quorum_key)
		}
		_ => None,
	};
	let (new_manifest_hash, kinds, key_forward) = validate_manifest(
		new_manifest_envelope,
		old_manifest_envelope,
		attestation_doc,
	)?;

	let eph_key_bytes = attestation_doc
		.public_key
		.as_ref()
		.ok_or(ProtocolError::MissingEphemeralKey)?;
	let (p256_key, auth_key_id) = kinds.split_public_key(eph_key_bytes);

	let quorum_key = state.handles.get_quorum_key()?;
	// 10. Encrypt the Quorum Key to the New Node's P-256 Ephemeral Key or, for an
	// ML-KEM-1024+P-384 key forward, to its attested one-time target, and sign
	// the ciphertext with the Quorum Key.
	let encrypted_quorum_key = match key_forward {
		Transport::P256 {} => {
			let eph_key = P256Public::from_bytes(p256_key)
				.map_err(|_| ProtocolError::InvalidEphemeralKey)?;
			eph_key.encrypt(&quorum_key.to_master_seed()[..])?
		}
		Transport::MlKem1024P384 {} => {
			let (auth_key, target) = auth_key_and_target
				.ok_or(ProtocolError::MissingKeyForwardTarget)?;
			let target = base64url::decode(target)
				.and_then(|target| SignedTarget::from_cbor(&target))
				.map_err(|_| ProtocolError::KeyForwardTargetMismatch)?;
			let auth_key = base64url::decode(auth_key)
				.map_err(|_| ProtocolError::KeyForwardAuthKeyMismatch)?;
			encrypt_to_attested_target(
				auth_key_id,
				&new_manifest_hash,
				&auth_key,
				&target,
				KEY_FORWARD,
				&new_manifest_hash,
				&quorum_key.to_master_seed()[..],
			)
			.map_err(|e| match e {
				AttestedTargetError::KeySet(
					qos_key_set::Error::KeyId | qos_key_set::Error::PublicKey,
				) => ProtocolError::KeyForwardAuthKeyMismatch,
				AttestedTargetError::KeySet(qos_key_set::Error::Signature) => {
					ProtocolError::InvalidKeyForwardTargetSignature
				}
				AttestedTargetError::KeySet(qos_key_set::Error::Crypto) => {
					ProtocolError::KeySetCrypto
				}
				_ => ProtocolError::KeyForwardTargetMismatch,
			})?
			.to_cbor()
		}
	};
	let signature = match v3_quorum_key {
		Some(AnyKeyId::MlDsa87(_)) => quorum_keys(&quorum_key)?
			.sign(KEY_FORWARD_AUTH, &encrypted_quorum_key)
			.map_err(|_| ProtocolError::KeySetCrypto)?
			.to_cbor(),
		Some(AnyKeyId::P256(_)) | None => {
			quorum_key.sign(&encrypted_quorum_key)?
		}
	};

	Ok(EncryptedQuorumKey { encrypted_quorum_key, signature })
}

/// Manifest validation logic. Extracted to make unit testing easier.
fn validate_manifest(
	new_manifest_envelope: impl Into<VersionedManifestEnvelope>,
	old_manifest_envelope: impl Into<VersionedManifestEnvelope>,
	attestation_doc: &AttestationDoc,
) -> Result<(Hash256, EphemeralKinds, Transport), ProtocolError> {
	let new_manifest_envelope = new_manifest_envelope.into();
	let old_manifest_envelope = old_manifest_envelope.into();
	// 2. Check the signatures over the New Manifest. Ensures that K Manifest
	// Set Members approved the New Manifest.
	new_manifest_envelope.check_approvals()?;

	if new_manifest_envelope.has_share_set_approvals() {
		return Err(ProtocolError::BadShareSetApprovals);
	}

	let key_forward = new_manifest_envelope.transports().1;
	if key_forward != old_manifest_envelope.transports().1 {
		return Err(ProtocolError::KeyForwardTransportMismatch);
	}
	let kinds = EphemeralKinds::of(&new_manifest_envelope);
	let new_manifest = new_manifest_envelope.manifest();
	let old_manifest = old_manifest_envelope.manifest();
	let new_manifest_hash = new_manifest.manifest_hash();

	if let (
		VersionedManifest::V3(old_manifest),
		VersionedManifest::V3(new_manifest),
	) = (&old_manifest, &new_manifest)
	{
		check_namespace_v3(old_manifest, new_manifest)?;
	} else {
		check_namespace(&old_manifest, &new_manifest)?;
	}
	let (old_nonce, new_nonce) =
		(old_manifest.namespace_nonce(), new_manifest.namespace_nonce());

	// The New Manifest's nonce must be at least the Local Manifest's, and an
	// equal nonce needs an equal hash. Manifest Set members keep nonces in
	// order across the namespace by raising it on every change.
	if old_nonce > new_nonce {
		return Err(ProtocolError::LowNonce {
			expected: old_nonce,
			actual: new_nonce,
		});
	} else if old_nonce == new_nonce {
		let old_manifest_hash = old_manifest.manifest_hash();
		if old_manifest_hash != new_manifest_hash {
			return Err(ProtocolError::DifferentManifest {
				expected: qos_hex::encode(&old_manifest_hash),
				actual: qos_hex::encode(&new_manifest_hash),
			});
		}
	}

	// 7. Verify the setup attestation against the New Manifest: the manifest
	// hash in `user_data`, PCR0 to PCR3, every release-pinned PCR, and the
	// PCR16 setup commitment. K Manifest Set approvals vouch that PCR0 to PCR2
	// are a wanted QOS version.
	let expected = ManifestAttestationInput {
		manifest_hash: &new_manifest_hash,
		pcr0: &new_manifest.enclave().pcr0,
		pcr1: &new_manifest.enclave().pcr1,
		pcr2: &new_manifest.enclave().pcr2,
		pcr3: &new_manifest.enclave().pcr3,
	};
	kinds.verify_setup_attestation(attestation_doc, expected)?;

	// 9. PCR3 is the IAM role of the enclave's EC2 host, which holds the AWS
	// organization's unique ID. Matching it keeps the Quorum Key away from an
	// enclave another party runs with an otherwise identical setup.
	if old_manifest.enclave().pcr3 != new_manifest.enclave().pcr3 {
		return Err(ProtocolError::DifferentPcr3 {
			expected: qos_hex::encode(&old_manifest.enclave().pcr3),
			actual: qos_hex::encode(&new_manifest.enclave().pcr3),
		});
	}

	Ok((new_manifest_hash, kinds, key_forward))
}

/// Steps 3 through 5 of [`validate_manifest`] for manifests before v3.
fn check_namespace(
	old_manifest: &VersionedManifest,
	new_manifest: &VersionedManifest,
) -> Result<(), ProtocolError> {
	let (
		Some(old_namespace),
		Some(new_namespace),
		Some(old_manifest_set),
		Some(new_manifest_set),
	) = (
		old_manifest.namespace(),
		new_manifest.namespace(),
		old_manifest.manifest_set(),
		new_manifest.manifest_set(),
	)
	else {
		return Err(ProtocolError::ManifestV3NotSupported);
	};

	// 3. Check that the Quorum Key of the Local Manifest matches the Quorum Key
	// of the New Manifest. This ensures the request is for the correct Quorum
	// Key.
	if old_namespace.quorum_key != new_namespace.quorum_key {
		return Err(ProtocolError::DifferentQuorumKey {
			expected: qos_hex::encode(&old_namespace.quorum_key),
			actual: qos_hex::encode(&new_namespace.quorum_key),
		});
	}

	// 4. Check that the Manifest Set of the New Manifest matches the Manifest
	// Set of the Local Manifest. Ensures that the signatures are from a trusted
	// Manifest Set. Note that there is still a vulnerability here if we have
	// try to retire a Manifest Set because a critical threshold of it was
	// compromised - that malicious Manifest Set could boot off of an Original
	// Node - thus it's important to retire all Original Nodes ASAP that use
	// compromised Manifest Sets.
	{
		let mut old_members = old_manifest_set.members.clone();
		let mut new_members = new_manifest_set.members.clone();
		old_members.sort();
		new_members.sort();
		if old_manifest_set.threshold != new_manifest_set.threshold
			|| old_members != new_members
		{
			let old_set = crate::protocol::services::boot::ManifestSet {
				threshold: old_manifest_set.threshold,
				members: old_members,
			};
			let new_set = crate::protocol::services::boot::ManifestSet {
				threshold: new_manifest_set.threshold,
				members: new_members,
			};
			return Err(ProtocolError::DifferentManifestSet {
				expected: qos_hex::encode(&old_set.qos_hash()),
				actual: qos_hex::encode(&new_set.qos_hash()),
			});
		}
	}

	// 5. Check that the Namespace of the Local Manifest matches the namespace
	// of the New Manifest. Namespaces are a social construct, but we only want
	// to allow forwarding a Quorum Key to Nodes in the same Namespace to help
	// ensure that the nonce is not abused.
	if old_namespace.name != new_namespace.name {
		return Err(ProtocolError::DifferentNamespaceName {
			expected: old_namespace.name.clone(),
			actual: new_namespace.name.clone(),
		});
	}

	Ok(())
}

/// Steps 3 through 5 of [`validate_manifest`] for v3 manifests.
fn check_namespace_v3(
	old_manifest: &ManifestV3,
	new_manifest: &ManifestV3,
) -> Result<(), ProtocolError> {
	let (old_namespace, new_namespace) =
		(&old_manifest.namespace, &new_manifest.namespace);
	if old_namespace.quorum_key != new_namespace.quorum_key {
		return Err(ProtocolError::DifferentQuorumKey {
			expected: old_namespace.quorum_key.to_string(),
			actual: new_namespace.quorum_key.to_string(),
		});
	}

	let (old_set, new_set) =
		(&old_manifest.manifest_set, &new_manifest.manifest_set);
	if old_set.threshold != new_set.threshold
		|| old_set.members.len() != new_set.members.len()
		|| !old_set.members.iter().all(|m| new_set.members.contains(m))
	{
		return Err(ProtocolError::DifferentManifestSet {
			expected: qos_hex::encode(&canonical_json_hash(old_set)),
			actual: qos_hex::encode(&canonical_json_hash(new_set)),
		});
	}

	if old_namespace.name != new_namespace.name {
		return Err(ProtocolError::DifferentNamespaceName {
			expected: old_namespace.name.clone(),
			actual: new_namespace.name.clone(),
		});
	}
	Ok(())
}

fn verify_and_extract_attestation_doc_from_der(
	cose_sign1_der: &[u8],
	nsm: &dyn qos_nsm::NsmProvider,
) -> Result<AttestationDoc, ProtocolError> {
	let current_time_milliseconds = nsm.timestamp_ms()?;
	let current_time_seconds = current_time_milliseconds / 1_000;
	// The trust anchor follows the NSM provider: the AWS Nitro root CA in
	// production, or the mock root CA when running with a mock provider.
	let der_cert = nsm.attestation_root_ca_der();
	attestation_doc_from_der(cose_sign1_der, &der_cert, current_time_seconds)
		.map_err(Into::into)
}

#[cfg(test)]
mod test {
	use std::collections::BTreeMap;

	use aws_nitro_enclaves_nsm_api::api::{AttestationDoc, Digest};
	use qos_crypto::sha_256;
	use qos_nsm::{
		NsmProvider,
		mock::MockNsm,
		nitro,
		types::{NsmRequest, NsmResponse},
	};
	use qos_p256::P256Pair;
	use qos_test_primitives::PathWrapper;
	use serde_bytes::ByteBuf;

	use super::{
		boot_key_forward, export_key, export_key_internal, validate_manifest,
	};
	use crate::{
		handles::Handles,
		protocol::{
			ProtocolError, ProtocolPhase, ProtocolState, QosHash,
			services::{
				boot::{
					Approval, Manifest, ManifestEnvelope, ManifestSet,
					Namespace, NitroConfig, PivotConfig, QuorumMember,
					RestartPolicy, ShareSet,
				},
				key::{EncryptedQuorumKey, inject_key},
			},
		},
	};

	struct TestArgs {
		manifest_envelope: ManifestEnvelope,
		#[allow(dead_code)]
		members_with_keys: Vec<(P256Pair, QuorumMember)>,
		att_doc: AttestationDoc,
		eph_pair: P256Pair,
		quorum_pair: P256Pair,
		pivot: Vec<u8>,
	}

	#[allow(clippy::too_many_lines)]
	fn get_test_args() -> TestArgs {
		let quorum_pair = P256Pair::generate().unwrap();
		let member1_pair = P256Pair::generate().unwrap();
		let member2_pair = P256Pair::generate().unwrap();
		let member3_pair = P256Pair::generate().unwrap();

		let pivot = b"this is a pivot binary".to_vec();

		let quorum_members = vec![
			QuorumMember {
				alias: "member1".to_string(),
				pub_key: member1_pair.public_key().to_bytes(),
			},
			QuorumMember {
				alias: "member2".to_string(),
				pub_key: member2_pair.public_key().to_bytes(),
			},
			QuorumMember {
				alias: "member3".to_string(),
				pub_key: member3_pair.public_key().to_bytes(),
			},
		];

		let members_with_keys = vec![
			(member1_pair, quorum_members.first().unwrap().clone()),
			(member2_pair, quorum_members.get(1).unwrap().clone()),
			(member3_pair, quorum_members.get(2).unwrap().clone()),
		];

		let pcr0 = vec![4; 32];
		let pcr1 = vec![3; 32];
		let pcr2 = vec![2; 32];
		let pcr3 = vec![1; 32];
		let manifest = Manifest {
			namespace: Namespace {
				nonce: 420,
				name: "mock namespace".to_string(),
				quorum_key: quorum_pair.public_key().to_bytes(),
			},
			enclave: NitroConfig {
				pcr0: pcr0.clone(),
				pcr1: pcr1.clone(),
				pcr2: pcr2.clone(),
				pcr3: pcr3.clone(),
				aws_root_certificate: b"mock cert".to_vec(),
				qos_commit: "mock qos commit".to_string(),
			},
			pivot: PivotConfig {
				hash: sha_256(&pivot),
				restart: RestartPolicy::Always,
				args: vec![],
				..Default::default()
			},
			manifest_set: ManifestSet { threshold: 2, members: quorum_members },
			share_set: ShareSet { threshold: 2, members: vec![] },
			..Default::default()
		};

		let manifest_set_approvals = (0..2)
			.map(|i| {
				let (pair, member) = &members_with_keys[i];
				Approval {
					signature: pair.sign(&manifest.qos_hash()).unwrap(),
					member: member.clone(),
				}
			})
			.collect();

		let eph_pair = P256Pair::generate().unwrap();
		let eph_pub_key = eph_pair.public_key().to_bytes();

		let mut pcr_map = BTreeMap::new();
		for idx in 0..nitro::ATTESTABLE_PCR_COUNT {
			pcr_map.insert(
				usize::from(idx),
				ByteBuf::from(vec![0u8; nitro::PCR_SHA384_LEN]),
			);
		}
		pcr_map.insert(0, ByteBuf::from(pcr0));
		pcr_map.insert(1, ByteBuf::from(pcr1));
		pcr_map.insert(2, ByteBuf::from(pcr2));
		pcr_map.insert(3, ByteBuf::from(pcr3));
		pcr_map.insert(
			usize::from(nitro::SETUP_MANIFEST_COMMITMENT_PCR_INDEX),
			ByteBuf::from(
				nitro::expected_manifest_commitment_pcr::<nitro::Setup>(
					&manifest.qos_hash(),
					&eph_pub_key,
				)
				.unwrap()
				.to_vec(),
			),
		);

		let att_doc = AttestationDoc {
			module_id: String::default(),
			cabundle: Vec::default(),
			pcrs: pcr_map,
			timestamp: u64::default(),
			nonce: None,
			public_key: Some(ByteBuf::from(eph_pub_key)),
			user_data: Some(ByteBuf::from(manifest.qos_hash())),
			digest: Digest::SHA384,
			certificate: ByteBuf::default(),
		};

		let manifest_envelope = ManifestEnvelope {
			manifest,
			manifest_set_approvals,
			share_set_approvals: Vec::default(),
		};

		TestArgs {
			manifest_envelope,
			members_with_keys,
			att_doc,
			eph_pair,
			quorum_pair,
			pivot,
		}
	}

	mod boot_key_forward {
		use super::*;

		#[test]
		fn accepts_approved_manifest() {
			let TestArgs { manifest_envelope, pivot, .. } = get_test_args();

			let pivot_file = PathWrapper::from(
				"/tmp/boot_key_forward_accepts_approved_manifest.pivot",
			);
			let ephemeral_file = PathWrapper::from(
				"/tmp/boot_key_accepts_approved_manifest.eph.secret",
			);
			let manifest_file = PathWrapper::from(
				"/tmp/boot_key_accepts_approved_manifest.manifest",
			);

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				"qorum".to_string(),
				manifest_file.display().to_string(),
				pivot_file.display().to_string(),
			);
			let mut state = ProtocolState::new(
				Box::new(MockNsm::new()),
				handles.clone(),
				None,
			);

			let response =
				boot_key_forward(&mut state, &manifest_envelope, &pivot)
					.unwrap()
					.0;
			if let NsmResponse::Attestation { document } = response {
				assert!(!document.is_empty());
			} else {
				panic!()
			}

			assert!(handles.pivot_exists());
			assert_eq!(
				handles.get_manifest_envelope().unwrap(),
				crate::protocol::services::boot::VersionedManifestEnvelope::V1(
					manifest_envelope,
				)
			);

			handles.get_ephemeral_key().unwrap();
		}

		#[test]
		fn rejects_manifest_if_not_enough_approvals() {
			let TestArgs { mut manifest_envelope, pivot, .. } = get_test_args();

			let pivot_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_not_enough_approvals.pivot",
			);
			let ephemeral_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_not_enough_approvals.secret",
			);
			let manifest_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_not_enough_approvals.manifest",
			);

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				"qorum".to_string(),
				manifest_file.display().to_string(),
				pivot_file.display().to_string(),
			);
			let mut state = ProtocolState::new(
				Box::new(MockNsm::new()),
				handles.clone(),
				None,
			);

			// Remove an approval
			manifest_envelope.manifest_set_approvals.pop().unwrap();
			let err = boot_key_forward(&mut state, &manifest_envelope, &pivot);
			assert_eq!(Err(ProtocolError::NotEnoughApprovals), err,);

			// check that nothing was written
			assert!(!handles.pivot_exists());
			assert!(!handles.manifest_envelope_exists());
			// phase hasn't changed
			assert_eq!(
				state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}

		#[test]
		fn rejects_manifest_if_wrong_pivot_hash() {
			let TestArgs { manifest_envelope, .. } = get_test_args();

			let pivot_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_wrong_pivot_hash.pivot",
			);
			let ephemeral_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_wrong_pivot_hash.secret",
			);
			let manifest_file = PathWrapper::from(
				"/tmp/boot_key_rejects_manifest_if_wrong_pivot_hash.manifest",
			);

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				"qorum".to_string(),
				manifest_file.display().to_string(),
				pivot_file.display().to_string(),
			);
			let mut state = ProtocolState::new(
				Box::new(MockNsm::new()),
				handles.clone(),
				None,
			);

			// Use a different pivot then what is referenced in the manifest
			let other_pivot = b"other pivot".to_vec();
			let err =
				boot_key_forward(&mut state, &manifest_envelope, &other_pivot);
			assert!(
				matches!(err, Err(ProtocolError::InvalidPivotHash { .. })),
				"expected InvalidPivotHash error, got {err:?}"
			);

			// check that nothing was written
			assert!(!handles.pivot_exists());
			assert!(!handles.manifest_envelope_exists());
			// phase hasn't changed
			assert_eq!(
				state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}

		#[test]
		fn rejects_manifest_with_bad_approval_signature() {
			let TestArgs { mut manifest_envelope, pivot, .. } = get_test_args();

			let pivot_file = PathWrapper::from(
				"/tmp/boot_key_rejects_rejects_manifest_with_bad_approval_signature.pivot",
			);
			let ephemeral_file = PathWrapper::from(
				"/tmp/boot_key_rejects_rejects_manifest_with_bad_approval_signature.secret",
			);
			let manifest_file = PathWrapper::from(
				"/tmp/boot_key_rejects_rejects_manifest_with_bad_approval_signature.manifest",
			);

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				"quorum".to_string(),
				manifest_file.display().to_string(),
				pivot_file.display().to_string(),
			);
			let mut state = ProtocolState::new(
				Box::new(MockNsm::new()),
				handles.clone(),
				None,
			);

			// Change the signature to something invalid
			manifest_envelope.manifest_set_approvals[0].signature = vec![1; 32];
			let bad_approval =
				manifest_envelope.manifest_set_approvals[0].clone();

			let err = boot_key_forward(&mut state, &manifest_envelope, &pivot);
			assert_eq!(
				Err(ProtocolError::InvalidManifestApproval(bad_approval)),
				err,
			);

			// check that nothing was written
			assert!(!handles.pivot_exists());
			assert!(!handles.manifest_envelope_exists());
			// phase hasn't changed
			assert_eq!(
				state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}

		#[test]
		fn rejects_manifest_with_approval_from_non_member() {
			let TestArgs { mut manifest_envelope, pivot, .. } = get_test_args();

			let non_member_pair = P256Pair::generate().unwrap();
			let non_member = QuorumMember {
				alias: "member1".to_string(),
				pub_key: non_member_pair.public_key().to_bytes(),
			};
			let non_member_approval = Approval {
				signature: non_member_pair
					.sign(&manifest_envelope.manifest.qos_hash())
					.unwrap(),
				member: non_member,
			};

			let pivot_file = PathWrapper::from(
				"/tmp/boot_key_reject_manifest_with_approval_from_non_memberpivot",
			);
			let ephemeral_file = PathWrapper::from(
				"/tmp/boot_key_reject_manifest_with_approval_from_non_membersecret",
			);
			let manifest_file = PathWrapper::from(
				"/tmp/boot_key_reject_manifest_with_approval_from_non_membermanifest",
			);

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				"quorum".to_string(),
				manifest_file.display().to_string(),
				pivot_file.display().to_string(),
			);
			let mut state = ProtocolState::new(
				Box::new(MockNsm::new()),
				handles.clone(),
				None,
			);

			// Add an approval from a random key
			manifest_envelope.manifest_set_approvals.push(non_member_approval);

			let err = boot_key_forward(&mut state, &manifest_envelope, &pivot);
			assert_eq!(Err(ProtocolError::NotManifestSetMember), err,);

			// check that nothing was written
			assert!(!handles.pivot_exists());
			assert!(!handles.manifest_envelope_exists());
			// phase hasn't changed
			assert_eq!(
				state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}
	}

	mod validate_manifest {
		use super::*;
		#[test]
		fn accepts_matching_manifests() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			assert!(
				validate_manifest(
					&manifest_envelope,
					&manifest_envelope,
					&att_doc
				)
				.is_ok()
			);
		}

		#[test]
		fn accepts_manifest_with_greater_nonce() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.namespace.nonce -= 1;

			assert!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				)
				.is_ok()
			);
		}

		#[test]
		fn rejects_manifest_with_lower_nonce() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.namespace.nonce += 1;

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::LowNonce { .. })
			));
		}

		#[test]
		fn rejects_manifest_with_matching_nonce_different_hash() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.enclave.pcr0 = vec![128; 32];

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentManifest { .. })
			));
		}

		#[test]
		fn rejects_manifest_with_different_quorum_key() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			let different_quorum_key =
				P256Pair::generate().unwrap().public_key().to_bytes();
			old_manifest_envelope.manifest.namespace.quorum_key =
				different_quorum_key;

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentQuorumKey { .. })
			));
		}

		#[test]
		fn does_not_accept_manifest_with_different_manifest_set() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.manifest_set.members.pop();
			old_manifest_envelope.manifest.namespace.nonce -= 1;

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentManifestSet { .. })
			));

			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.manifest_set.threshold = 1;
			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentManifestSet { .. })
			));
		}

		#[test]
		fn accepts_manifest_with_different_ordered_manifest_set_members() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			let last_member =
				old_manifest_envelope.manifest.manifest_set.members.remove(2);
			old_manifest_envelope
				.manifest
				.manifest_set
				.members
				.insert(0, last_member);

			old_manifest_envelope.manifest.namespace.nonce -= 1;

			assert!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				)
				.is_ok(),
			);
		}

		#[test]
		fn rejects_manifest_with_different_namespace_name() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.namespace.name =
				"other namespace".to_string();

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentNamespaceName { .. }),
			));
		}

		#[test]
		fn reject_manifest_with_different_pcr3() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut old_manifest_envelope = manifest_envelope.clone();
			old_manifest_envelope.manifest.enclave.pcr3 = vec![128; 32];
			old_manifest_envelope.manifest.namespace.nonce -= 1;

			assert!(matches!(
				validate_manifest(
					&manifest_envelope,
					&old_manifest_envelope,
					&att_doc
				),
				Err(ProtocolError::DifferentPcr3 { .. }),
			));
		}

		#[test]
		fn errors_with_two_few_manifest_approvals() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();

			new_manifest_envelope.manifest_set_approvals.pop().unwrap();
			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				)
				.err(),
				Some(ProtocolError::NotEnoughApprovals)
			);
		}

		#[test]
		fn rejects_manifest_with_bad_approval_signature() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();

			new_manifest_envelope.manifest_set_approvals[0].signature =
				vec![1; 32];
			let bad_approval =
				new_manifest_envelope.manifest_set_approvals[0].clone();

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				)
				.err(),
				Some(ProtocolError::InvalidManifestApproval(bad_approval))
			);
		}

		#[test]
		fn rejects_manifest_with_approval_from_non_member() {
			let TestArgs { manifest_envelope, att_doc, .. } = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			let non_member_pair = P256Pair::generate().unwrap();

			let non_member = QuorumMember {
				alias: "member1".to_string(),
				pub_key: non_member_pair.public_key().to_bytes(),
			};
			let non_member_approval = Approval {
				signature: non_member_pair
					.sign(&manifest_envelope.manifest.qos_hash())
					.unwrap(),
				member: non_member,
			};
			// Add approval from
			new_manifest_envelope
				.manifest_set_approvals
				.push(non_member_approval);

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				)
				.err(),
				Some(ProtocolError::NotManifestSetMember)
			);
		}
	}

	mod validate_manifest_attestation_tests {
		use super::*;
		#[test]
		fn errors_if_pcr0_does_match_attestation_doc() {
			let TestArgs {
				manifest_envelope,
				mut att_doc,
				members_with_keys,
				..
			} = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			new_manifest_envelope.manifest.namespace.nonce += 1;
			new_manifest_envelope.manifest.enclave.pcr0 = vec![128; 32];

			let new_manifest_hash = new_manifest_envelope.manifest.qos_hash();
			att_doc.user_data = Some(ByteBuf::from(new_manifest_hash));

			let manifest_set_approvals = (0..2)
				.map(|i| {
					let (pair, member) = &members_with_keys[i];
					Approval {
						signature: pair.sign(&new_manifest_hash).unwrap(),
						member: member.clone(),
					}
				})
				.collect();
			new_manifest_envelope.manifest_set_approvals =
				manifest_set_approvals;

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				)
				.err(),
				Some(ProtocolError::QosAttestError(
					"DifferentPcr0 { expected: \"8080808080808080808080808080808080808080808080808080808080808080\", actual: \"0404040404040404040404040404040404040404040404040404040404040404\" }".to_string()
				))
			);
		}

		#[test]
		fn errors_if_pcr1_does_match_attestation_doc() {
			let TestArgs {
				manifest_envelope,
				mut att_doc,
				members_with_keys,
				..
			} = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			new_manifest_envelope.manifest.namespace.nonce += 1;
			new_manifest_envelope.manifest.enclave.pcr1 = vec![128; 32];

			let new_manifest_hash = new_manifest_envelope.manifest.qos_hash();
			att_doc.user_data = Some(ByteBuf::from(new_manifest_hash));

			let manifest_set_approvals = (0..2)
				.map(|i| {
					let (pair, member) = &members_with_keys[i];
					Approval {
						signature: pair.sign(&new_manifest_hash).unwrap(),
						member: member.clone(),
					}
				})
				.collect();
			new_manifest_envelope.manifest_set_approvals =
				manifest_set_approvals;

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				)
				.err(),
				Some(ProtocolError::QosAttestError(
					"DifferentPcr1 { expected: \"8080808080808080808080808080808080808080808080808080808080808080\", actual: \"0303030303030303030303030303030303030303030303030303030303030303\" }".to_string()
				))
			);
		}

		#[test]
		fn errors_if_pcr2_does_match_attesation_doc() {
			let TestArgs {
				manifest_envelope,
				mut att_doc,
				members_with_keys,
				..
			} = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			new_manifest_envelope.manifest.namespace.nonce += 1;
			new_manifest_envelope.manifest.enclave.pcr2 = vec![128; 32];

			let new_manifest_hash = new_manifest_envelope.manifest.qos_hash();
			att_doc.user_data = Some(ByteBuf::from(new_manifest_hash));

			let manifest_set_approvals = (0..2)
				.map(|i| {
					let (pair, member) = &members_with_keys[i];
					Approval {
						signature: pair.sign(&new_manifest_hash).unwrap(),
						member: member.clone(),
					}
				})
				.collect();
			new_manifest_envelope.manifest_set_approvals =
				manifest_set_approvals;

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				)
				.err(),
				Some(ProtocolError::QosAttestError(
					"DifferentPcr2 { expected: \"8080808080808080808080808080808080808080808080808080808080808080\", actual: \"0202020202020202020202020202020202020202020202020202020202020202\" }".to_string()
				))
			);
		}

		#[test]
		fn errors_if_pcr3_does_match_attestation_doc() {
			let TestArgs {
				manifest_envelope,
				mut att_doc,
				members_with_keys,
				..
			} = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			new_manifest_envelope.manifest.namespace.nonce += 1;
			new_manifest_envelope.manifest.enclave.pcr3 = vec![128; 32];

			let new_manifest_hash = new_manifest_envelope.manifest.qos_hash();
			att_doc.user_data = Some(ByteBuf::from(new_manifest_hash));

			let manifest_set_approvals = (0..2)
				.map(|i| {
					let (pair, member) = &members_with_keys[i];
					Approval {
						signature: pair.sign(&new_manifest_hash).unwrap(),
						member: member.clone(),
					}
				})
				.collect();
			new_manifest_envelope.manifest_set_approvals =
				manifest_set_approvals;

			assert_eq!(
				validate_manifest(
					&new_manifest_envelope,
					&manifest_envelope,
					&att_doc
				)
				.err(),
				Some(ProtocolError::QosAttestError(
					"DifferentPcr3 { expected: \"8080808080808080808080808080808080808080808080808080808080808080\", actual: \"0101010101010101010101010101010101010101010101010101010101010101\" }".to_string()
				))
			);
		}

		#[test]
		fn errors_if_manifest_hash_does_not_match_attestation_doc() {
			let TestArgs {
				manifest_envelope, att_doc, members_with_keys, ..
			} = get_test_args();
			let mut new_manifest_envelope = manifest_envelope.clone();
			new_manifest_envelope.manifest.namespace.nonce += 1;

			let manifest_set_approvals = (0..2)
				.map(|i| {
					let (pair, member) = &members_with_keys[i];
					Approval {
						signature: pair
							.sign(&new_manifest_envelope.manifest.qos_hash())
							.unwrap(),
						member: member.clone(),
					}
				})
				.collect();
			new_manifest_envelope.manifest_set_approvals =
				manifest_set_approvals;

			// Don't update the manifest hash in the attestation doc

			let err = validate_manifest(
				&new_manifest_envelope,
				&manifest_envelope,
				&att_doc,
			);
			// The hash values are dynamically generated, so we check the error format
			assert!(
				matches!(&err, Err(ProtocolError::QosAttestError(msg)) if msg.starts_with("DifferentUserData {"))
			);
		}
	}
	mod export_key_inner {
		use super::*;
		use crate::protocol::services::key::EncryptedQuorumKey;

		/// Set up handles for an "old" enclave that has a manifest, quorum
		/// key, and its own ephemeral key on disk.
		fn setup_export_key_handles(
			name: &str,
			manifest_envelope: &ManifestEnvelope,
			quorum_pair: &P256Pair,
		) -> Handles {
			let temp_dir = std::env::temp_dir();
			let ephemeral_file = temp_dir
				.join(format!("{name}.eph.secret"))
				.to_string_lossy()
				.into_owned();
			let quorum_file = temp_dir
				.join(format!("{name}.quorum.secret"))
				.to_string_lossy()
				.into_owned();
			let manifest_file = temp_dir
				.join(format!("{name}.manifest"))
				.to_string_lossy()
				.into_owned();

			P256Pair::generate().unwrap().to_hex_file(&ephemeral_file).unwrap();
			quorum_pair.to_hex_file(&quorum_file).unwrap();
			std::fs::write(
				&manifest_file,
				serde_json::to_vec(manifest_envelope).unwrap(),
			)
			.unwrap();

			Handles::new(
				ephemeral_file,
				quorum_file,
				manifest_file,
				"pivot".to_string(),
			)
		}

		/// Build a mock NSM whose PCR bank matches the manifest measurements
		/// and setup commitment, mirroring the state of a "new" enclave that
		/// booted with `manifest_envelope` and `eph_pair`.
		fn new_enclave_mock_nsm(
			manifest_envelope: &ManifestEnvelope,
			eph_pair: &P256Pair,
		) -> MockNsm {
			let manifest = &manifest_envelope.manifest;
			let setup_commitment_pcr =
				nitro::expected_manifest_commitment_pcr::<nitro::Setup>(
					&manifest.qos_hash(),
					&eph_pair.public_key().to_bytes(),
				)
				.unwrap();

			MockNsm::new()
				.with_pcr(0, manifest.enclave.pcr0.clone())
				.with_pcr(1, manifest.enclave.pcr1.clone())
				.with_pcr(2, manifest.enclave.pcr2.clone())
				.with_pcr(3, manifest.enclave.pcr3.clone())
				.with_pcr(
					nitro::SETUP_MANIFEST_COMMITMENT_PCR_INDEX,
					setup_commitment_pcr.to_vec(),
				)
		}

		/// Request a signed attestation document like a "new" enclave would
		/// return from a key forward boot.
		fn signed_attestation_document(
			nsm: &MockNsm,
			manifest_envelope: &ManifestEnvelope,
			eph_pair: &P256Pair,
		) -> Vec<u8> {
			let NsmResponse::Attestation { document } = nsm
				.nsm_process_request(NsmRequest::Attestation {
					user_data: Some(
						manifest_envelope.manifest.qos_hash().to_vec(),
					),
					nonce: None,
					public_key: Some(eph_pair.public_key().to_bytes()),
				})
			else {
				panic!("expected attestation response");
			};
			document
		}

		#[test]
		fn export_key_works_with_fully_verified_attestation_doc() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();
			let handles = setup_export_key_handles(
				"export_key_works_with_fully_verified_attestation_doc",
				&manifest_envelope,
				&quorum_pair,
			);

			let nsm = new_enclave_mock_nsm(&manifest_envelope, &eph_pair);
			let document = signed_attestation_document(
				&nsm,
				&manifest_envelope,
				&eph_pair,
			);

			let mut state = ProtocolState::new(Box::new(nsm), handles, None);
			let EncryptedQuorumKey { encrypted_quorum_key, signature } =
				export_key(&mut state, &manifest_envelope, &document, None)
					.unwrap();

			// quorum key signature over payload is valid
			assert!(
				quorum_pair
					.public_key()
					.verify(&encrypted_quorum_key, &signature)
					.is_ok()
			);
			// the quorum key was encrypted to the *attested* ephemeral key
			let decrypted_quorum_secret =
				eph_pair.decrypt(&encrypted_quorum_key).unwrap();
			let reconstructed_quorum_pair =
				P256Pair::from_master_seed(&zeroize::Zeroizing::new(
					decrypted_quorum_secret[..].try_into().unwrap(),
				))
				.unwrap();
			assert!(quorum_pair == reconstructed_quorum_pair);
		}

		#[test]
		fn export_key_rejects_doc_not_signed_by_the_trusted_root() {
			/// A provider that serves mock-signed attestation docs but
			/// trusts the (default) AWS Nitro root when verifying peers.
			struct AwsRootMockNsm(MockNsm);
			impl NsmProvider for AwsRootMockNsm {
				fn nsm_process_request(
					&self,
					request: NsmRequest,
				) -> NsmResponse {
					self.0.nsm_process_request(request)
				}
				fn timestamp_ms(&self) -> Result<u64, nitro::AttestError> {
					self.0.timestamp_ms()
				}
				// `attestation_root_ca_der` is intentionally NOT overridden:
				// the default is the AWS Nitro root CA.
			}

			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();
			let handles = setup_export_key_handles(
				"export_key_rejects_doc_not_signed_by_the_trusted_root",
				&manifest_envelope,
				&quorum_pair,
			);

			let nsm = new_enclave_mock_nsm(&manifest_envelope, &eph_pair);
			let document = signed_attestation_document(
				&nsm,
				&manifest_envelope,
				&eph_pair,
			);

			let mut state = ProtocolState::new(
				Box::new(AwsRootMockNsm(nsm)),
				handles,
				None,
			);
			let Err(err) =
				export_key(&mut state, &manifest_envelope, &document, None)
			else {
				panic!("expected export_key to reject the document");
			};

			assert!(matches!(err, ProtocolError::QosAttestError(_)));
		}

		#[test]
		fn export_key_rejects_doc_with_wrong_pcrs() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();
			let handles = setup_export_key_handles(
				"export_key_rejects_doc_with_wrong_pcrs",
				&manifest_envelope,
				&quorum_pair,
			);

			// PCR0 does not match the manifest.
			let nsm = new_enclave_mock_nsm(&manifest_envelope, &eph_pair)
				.with_pcr(0, vec![128; 32]);
			let document = signed_attestation_document(
				&nsm,
				&manifest_envelope,
				&eph_pair,
			);

			let mut state = ProtocolState::new(Box::new(nsm), handles, None);
			let Err(err) =
				export_key(&mut state, &manifest_envelope, &document, None)
			else {
				panic!("expected export_key to reject the document");
			};

			assert!(matches!(err, ProtocolError::QosAttestError(_)));
		}

		#[test]
		fn works() {
			let TestArgs {
				manifest_envelope,
				att_doc,
				eph_pair,
				quorum_pair,
				..
			} = get_test_args();

			let ephemeral_file =
				PathWrapper::from("export_key_inner_works.eph.secret");
			eph_pair.to_hex_file(&*ephemeral_file).unwrap();

			let manifest_file =
				PathWrapper::from("export_key_inner_works.manifest");

			let quorum_file =
				PathWrapper::from("export_key_inner_works.quorum.secret");
			quorum_pair.to_hex_file(&*quorum_file).unwrap();

			std::fs::write(
				&*manifest_file,
				serde_json::to_vec(&manifest_envelope).unwrap(),
			)
			.unwrap();
			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				quorum_file.display().to_string(),
				manifest_file.display().to_string(),
				"pivot".to_string(),
			);

			let mut protocol_state =
				ProtocolState::new(Box::new(MockNsm::new()), handles, None);
			let EncryptedQuorumKey { encrypted_quorum_key, signature } =
				export_key_internal(
					&mut protocol_state,
					&manifest_envelope,
					&att_doc,
					None,
				)
				.unwrap();

			// quorum key signature over payload is valid
			assert!(
				quorum_pair
					.public_key()
					.verify(&encrypted_quorum_key, &signature)
					.is_ok()
			);

			let decrypted_quorum_secret =
				eph_pair.decrypt(&encrypted_quorum_key).unwrap();
			let reconstructed_quorum_pair =
				P256Pair::from_master_seed(&zeroize::Zeroizing::new(
					decrypted_quorum_secret[..].try_into().unwrap(),
				))
				.unwrap();
			assert!(quorum_pair == reconstructed_quorum_pair);
		}
	}

	mod inject_key {

		use std::{fs, path::Path};

		use super::*;

		#[test]
		fn works() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();

			let ephemeral_file =
				PathWrapper::from("inject_key_works.eph.secret");
			eph_pair.to_hex_file(&*ephemeral_file).unwrap();
			let manifest_file = PathWrapper::from("inject_key_works.manifest");
			let quorum_file =
				PathWrapper::from("inject_key_works.quorum.secret");
			std::fs::write(
				&*manifest_file,
				serde_json::to_vec(&manifest_envelope).unwrap(),
			)
			.unwrap();

			let encrypted_quorum_key = eph_pair
				.public_key()
				.encrypt(&quorum_pair.to_master_seed()[..])
				.unwrap();
			let signature = quorum_pair.sign(&encrypted_quorum_key).unwrap();

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				quorum_file.display().to_string(),
				manifest_file.display().to_string(),
				"pivot".to_string(),
			);
			let mut protocol_state =
				ProtocolState::new(Box::new(MockNsm::new()), handles, None);
			let live_eph_pair = P256Pair::generate().unwrap();
			protocol_state
				.set_pending_live_ephemeral_key(live_eph_pair.clone());
			protocol_state
				.transition(ProtocolPhase::WaitingForForwardedKey)
				.unwrap();

			let boot_eph_key = fs::read(&*ephemeral_file).unwrap();

			assert_eq!(
				inject_key(
					&mut protocol_state,
					EncryptedQuorumKey { encrypted_quorum_key, signature }
				),
				Ok(())
			);

			// writes the quorum key
			assert!(protocol_state.handles.quorum_key_exists());

			// Make sure the EK is persisted
			assert!(Path::new(&*ephemeral_file).exists());

			// Make sure the EK still exists, and ensure rotation happened post injection
			let new_eph_key = std::fs::read(&*ephemeral_file).unwrap();
			assert_ne!(new_eph_key, boot_eph_key);
			assert_eq!(
				new_eph_key,
				live_eph_pair.to_master_seed_hex().as_slice()
			);
		}

		#[test]
		fn rejects_wrong_encrypted_key() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();

			let ephemeral_file =
				PathWrapper::from("inject_rejects_bad_signature.eph.secret");
			eph_pair.to_hex_file(&*ephemeral_file).unwrap();
			let manifest_file =
				PathWrapper::from("inject_rejects_bad_signature.manifest");
			let quorum_file =
				PathWrapper::from("inject_rejects_bad_signature.quorum.secret");
			std::fs::write(
				&*manifest_file,
				serde_json::to_vec(&manifest_envelope).unwrap(),
			)
			.unwrap();

			let wrong_key = P256Pair::generate().unwrap();
			let encrypted_quorum_key = eph_pair
				.public_key()
				.encrypt(&wrong_key.to_master_seed()[..])
				.unwrap();
			let signature = quorum_pair.sign(&encrypted_quorum_key).unwrap();

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				quorum_file.display().to_string(),
				manifest_file.display().to_string(),
				"pivot".to_string(),
			);
			let mut protocol_state =
				ProtocolState::new(Box::new(MockNsm::new()), handles, None);

			assert_eq!(
				inject_key(
					&mut protocol_state,
					EncryptedQuorumKey { encrypted_quorum_key, signature }
				),
				Err(ProtocolError::WrongQuorumKey)
			);

			// does not write the quorum key
			assert!(!protocol_state.handles.quorum_key_exists());
			// does not change phase
			assert_eq!(
				protocol_state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}

		#[test]
		fn rejects_bad_signature() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();

			let ephemeral_file = PathWrapper::from(
				"inject_key_rejects_wrong_quorum_key.eph.secret",
			);
			eph_pair.to_hex_file(&*ephemeral_file).unwrap();
			let manifest_file = PathWrapper::from(
				"inject_key_rejects_wrong_quorum_key.manifest",
			);
			let quorum_file = PathWrapper::from(
				"inject_key_rejects_wrong_quorum_key.quorum.secret",
			);
			std::fs::write(
				&*manifest_file,
				serde_json::to_vec(&manifest_envelope).unwrap(),
			)
			.unwrap();

			let wrong_key = P256Pair::generate().unwrap();
			let encrypted_quorum_key = eph_pair
				.public_key()
				.encrypt(&quorum_pair.to_master_seed()[..])
				.unwrap();
			let signature = wrong_key.sign(&encrypted_quorum_key).unwrap();

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				quorum_file.display().to_string(),
				manifest_file.display().to_string(),
				"pivot".to_string(),
			);
			let mut protocol_state =
				ProtocolState::new(Box::new(MockNsm::new()), handles, None);

			assert_eq!(
				inject_key(
					&mut protocol_state,
					EncryptedQuorumKey { encrypted_quorum_key, signature }
				),
				Err(ProtocolError::InvalidEncryptedQuorumKeySignature)
			);

			// does not write the quorum key
			assert!(!protocol_state.handles.quorum_key_exists());
			// does not change phase
			assert_eq!(
				protocol_state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}

		#[test]
		fn rejects_invalid_quorum_key() {
			let TestArgs { manifest_envelope, eph_pair, quorum_pair, .. } =
				get_test_args();

			let ephemeral_file = PathWrapper::from(
				"inject_key_rejects_invalid_quorum_key.eph.secret",
			);
			eph_pair.to_hex_file(&*ephemeral_file).unwrap();
			let manifest_file = PathWrapper::from(
				"inject_key_rejects_invalid_quorum_key.manifest",
			);
			let quorum_file = PathWrapper::from(
				"inject_key_rejects_invalid_quorum_key.quorum.secret",
			);
			std::fs::write(
				&*manifest_file,
				serde_json::to_vec(&manifest_envelope).unwrap(),
			)
			.unwrap();

			let mut invalid_master_seed =
				zeroize::Zeroizing::new(quorum_pair.to_master_seed().to_vec());
			invalid_master_seed.remove(0);
			let invalid_encrypted_quorum_key =
				eph_pair.public_key().encrypt(&invalid_master_seed).unwrap();
			let signature =
				quorum_pair.sign(&invalid_encrypted_quorum_key).unwrap();

			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				quorum_file.display().to_string(),
				manifest_file.display().to_string(),
				"pivot".to_string(),
			);
			let mut protocol_state =
				ProtocolState::new(Box::new(MockNsm::new()), handles, None);

			assert_eq!(
				inject_key(
					&mut protocol_state,
					EncryptedQuorumKey {
						encrypted_quorum_key: invalid_encrypted_quorum_key,
						signature
					}
				),
				Err(ProtocolError::EncryptedQuorumKeyInvalidLen)
			);

			// does not write the quorum key
			assert!(!protocol_state.handles.quorum_key_exists());
			// does not change phase
			assert_eq!(
				protocol_state.get_phase(),
				ProtocolPhase::WaitingForBootInstruction
			);
		}
	}
}
