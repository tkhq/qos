//! Quorum Key provisioning logic and types.
use qos_hex::base64url;
use qos_key_set::{
	Envelope, EphemeralKeys, OneTimeDecryptionKey, OperatorKeyId, QuorumKeyId,
	Signature, SignedTarget, VerifyingKey,
	domain::{EncryptionDomain, SHARE_APPROVAL, SHARE_POST},
	legacy::P256KeyId,
	seed::QuorumSeed,
};
use qos_nsm::{nitro::unsafe_attestation_doc_from_der, types::NsmResponse};
use qos_p256::{P256Pair, P256Public};
use zeroize::Zeroizing;

use crate::protocol::{
	ProtocolError, ProtocolState,
	services::{
		attestation,
		boot::{
			AnyKeyId, Approval, ManifestV3, ShareApprovalV3, ShareSetMemberV3,
			Transport, VersionedManifestEnvelope,
		},
	},
};

/// How long an unused one-time target's key lives, by enclave time.
pub const TARGET_LIFETIME_MS: u64 = 3 * 60 * 60 * 1000;

/// The most open share-post targets; a new one evicts the oldest.
pub const MAX_OPEN_TARGETS: usize = 32;

/// The record a share-set member signs to post `envelope` to `target`.
#[must_use]
pub fn share_post_auth_record(
	manifest_hash: &[u8; 32],
	target: &SignedTarget,
	envelope: &str,
) -> String {
	encoded_share_post_auth_record(
		manifest_hash,
		&base64url::encode(&target.to_cbor()),
		envelope,
	)
}

fn encoded_share_post_auth_record(
	manifest_hash: &[u8; 32],
	encoded_target: &str,
	envelope: &str,
) -> String {
	format!(
		r#"{{"context":"{}","envelope_sha256":"{}","manifest_hash":"{}","target_sha256":"{}"}}"#,
		SHARE_APPROVAL.label(),
		base64url::encode(&qos_crypto::sha_256(envelope.as_bytes())),
		base64url::encode(manifest_hash),
		base64url::encode(&qos_crypto::sha_256(encoded_target.as_bytes())),
	)
}

pub(crate) struct ShareTargets {
	quorum_key: AnyKeyId<QuorumKeyId>,
	threshold: usize,
	manifest_hash: [u8; 32],
	slots: Vec<(ShareSetMemberV3, Slot)>,
	issued: u64,
}

enum Slot {
	Unissued,
	Open(Box<OneTimeTarget>, u64),
	Posted,
}

pub(crate) struct OneTimeTarget {
	pub(super) key: OneTimeDecryptionKey,
	pub(super) encoded: String,
	expires_at_ms: u64,
}

impl OneTimeTarget {
	pub(super) fn new(
		auth: &EphemeralKeys,
		domain: EncryptionDomain,
		manifest_hash: &[u8; 32],
		now_ms: u64,
	) -> Result<Self, ProtocolError> {
		let (key, signed) = auth
			.new_target(domain, manifest_hash)
			.map_err(|_| ProtocolError::KeySetCrypto)?;
		Ok(Self {
			key,
			encoded: base64url::encode(&signed.to_cbor()),
			expires_at_ms: now_ms.saturating_add(TARGET_LIFETIME_MS),
		})
	}

	pub(in crate::protocol) fn usable_at(&self, now_ms: u64) -> bool {
		now_ms < self.expires_at_ms
	}
}

impl ShareTargets {
	pub(crate) fn new(
		manifest: &ManifestV3,
		threshold: usize,
		manifest_hash: [u8; 32],
	) -> Self {
		let slots = manifest
			.share_set
			.members
			.iter()
			.map(|m| (m.clone(), Slot::Unissued))
			.collect();
		Self {
			quorum_key: manifest.namespace.quorum_key,
			threshold,
			manifest_hash,
			slots,
			issued: 0,
		}
	}

	pub(in crate::protocol) fn drop_expired(&mut self, now_ms: u64) {
		for (_, slot) in &mut self.slots {
			if let Slot::Open(target, _) = slot
				&& !target.usable_at(now_ms)
			{
				*slot = Slot::Unissued;
			}
		}
	}

	fn slot<'a>(
		slots: &'a mut [(ShareSetMemberV3, Slot)],
		member: &AnyKeyId<OperatorKeyId>,
	) -> Result<&'a mut (ShareSetMemberV3, Slot), ProtocolError> {
		slots
			.iter_mut()
			.find(|(holder, _)| holder.key_id == *member)
			.ok_or(ProtocolError::NotShareSetMember)
	}

	fn issue(
		&mut self,
		auth: &EphemeralKeys,
		member: &AnyKeyId<OperatorKeyId>,
		now_ms: u64,
	) -> Result<String, ProtocolError> {
		let (_, slot) = Self::slot(&mut self.slots, member)?;
		match slot {
			Slot::Posted => return Err(ProtocolError::SharePosted),
			Slot::Open(open, _) => return Ok(open.encoded.clone()),
			Slot::Unissued => {}
		}
		let target =
			OneTimeTarget::new(auth, SHARE_POST, &self.manifest_hash, now_ms)?;
		let encoded = target.encoded.clone();
		*slot = Slot::Open(Box::new(target), self.issued);
		self.issued = self.issued.saturating_add(1);

		let open = self
			.slots
			.iter()
			.filter(|(_, slot)| matches!(slot, Slot::Open(..)))
			.count();
		if open > MAX_OPEN_TARGETS
			&& let Some((_, oldest)) = self
				.slots
				.iter_mut()
				.filter_map(|(_, slot)| match slot {
					Slot::Open(_, serial) => Some((*serial, slot)),
					_ => None,
				})
				.min_by_key(|(serial, _)| *serial)
		{
			*oldest = Slot::Unissued;
		}
		Ok(encoded)
	}

	fn open(
		&mut self,
		member: &AnyKeyId<OperatorKeyId>,
		post: &SharePost<'_>,
	) -> Result<(Share, ShareApprovalV3), ProtocolError> {
		fn unauthenticated<E>(_: E) -> ProtocolError {
			ProtocolError::ShareHolderUnauthenticated
		}
		let (holder, slot) = Self::slot(&mut self.slots, member)?;
		// Any post uses up the target, even one that fails verification.
		let open = match std::mem::replace(slot, Slot::Unissued) {
			Slot::Open(open, _) => open,
			unopened => {
				*slot = unopened;
				return Err(ProtocolError::NoShareTarget);
			}
		};
		let record = encoded_share_post_auth_record(
			&self.manifest_hash,
			&open.encoded,
			post.envelope,
		);
		match member {
			AnyKeyId::P256(id) => {
				let key = P256Public::from_bytes(
					&qos_hex::decode(post.member_key)
						.map_err(unauthenticated)?,
				)
				.map_err(unauthenticated)?;
				if P256KeyId::from_public_key(&key) != *id {
					return Err(ProtocolError::ShareHolderUnauthenticated);
				}
				let signature =
					qos_hex::decode(post.signature).map_err(unauthenticated)?;
				key.verify(record.as_bytes(), &signature)
					.map_err(unauthenticated)
			}
			AnyKeyId::MlDsa87(id) => {
				let key = base64url::decode(post.member_key)
					.map_err(unauthenticated)
					.and_then(|key| {
						VerifyingKey::from_pinned(id, &key)
							.map_err(unauthenticated)
					})?;
				let signature = base64url::decode(post.signature)
					.map_err(unauthenticated)
					.and_then(|signature| {
						Signature::from_cbor(&signature)
							.map_err(unauthenticated)
					})?;
				key.verify(SHARE_APPROVAL, record.as_bytes(), &signature)
					.map_err(unauthenticated)
			}
		}?;
		let envelope = base64url::decode(post.envelope)
			.ok()
			.and_then(|envelope| Envelope::from_cbor(&envelope).ok())
			.ok_or(ProtocolError::DecryptionFailed)?;
		let share = open
			.key
			.decrypt(&envelope)
			.map_err(|_| ProtocolError::DecryptionFailed)?;
		*slot = Slot::Posted;
		let approval = ShareApprovalV3::SharePost {
			member: holder.clone(),
			record,
			member_key: post.member_key.to_owned(),
			signature: post.signature.to_owned(),
		};
		Ok((share, approval))
	}
}

pub(in crate::protocol) struct SharePost<'a> {
	pub envelope: &'a str,
	pub member_key: &'a str,
	pub signature: &'a str,
}

type Secret = Zeroizing<Vec<u8>>;
type Share = Zeroizing<Vec<u8>>;
type Shares = Vec<Share>;

/// Shamir Secret builder.
pub(crate) struct SecretBuilder {
	shares: Shares,
	members: Vec<P256KeyId>,
}

impl SecretBuilder {
	/// Create a instance of [`Self`].
	pub fn new() -> Self {
		Self { shares: Vec::new(), members: Vec::new() }
	}

	/// Add a share to later be used to reconstruct.
	pub(crate) fn add_share(
		&mut self,
		share: Share,
	) -> Result<(), ProtocolError> {
		if share.is_empty() {
			return Err(ProtocolError::InvalidShare);
		}

		self.shares.push(share);
		Ok(())
	}

	/// Attempt to reconstruct the secret from the
	pub(crate) fn build(&self) -> Result<Secret, ProtocolError> {
		let secret = qos_crypto::shamir::shares_reconstruct(&self.shares)
			.map_err(|e| ProtocolError::QosCrypto(format!("{e:?}")))?;

		if secret.is_empty() {
			return Err(ProtocolError::ReconstructionErrorEmptySecret);
		}

		Ok(secret)
	}

	/// The count of shares.
	pub(crate) fn count(&self) -> usize {
		self.shares.len()
	}

	pub(crate) fn clear(&mut self) {
		self.shares = vec![];
		self.members = vec![];
	}
}

pub(in crate::protocol) fn provision(
	encrypted_share: &[u8],
	approval: Approval,
	state: &mut ProtocolState,
) -> Result<bool, ProtocolError> {
	let manifest_envelope = state.handles.get_manifest_envelope()?;
	let (share_set, namespace) = match &manifest_envelope {
		VersionedManifestEnvelope::V3(envelope) => {
			return provision_v3(
				encrypted_share,
				approval,
				&envelope.manifest,
				state,
			);
		}
		VersionedManifestEnvelope::V2(envelope) => {
			(&envelope.manifest.share_set, &envelope.manifest.namespace)
		}
		VersionedManifestEnvelope::V1(envelope) => {
			(&envelope.manifest.share_set, &envelope.manifest.namespace)
		}
		VersionedManifestEnvelope::V0(envelope) => {
			(&envelope.manifest.share_set, &envelope.manifest.namespace)
		}
	};
	let manifest_hash = manifest_envelope.manifest_hash();

	// Check that the approval is valid
	// 1) the signature is valid. Note that we want to check signature before
	// interacting with data
	approval.verify(&manifest_hash)?;
	// 2) the approver belongs to the share set
	if !share_set.members.contains(&approval.member) {
		return Err(ProtocolError::NotShareSetMember);
	}

	// Record the share set approval
	state.handles.mutate_manifest_envelope(|mut envelope| {
		match &mut envelope {
			VersionedManifestEnvelope::V3(_) => {}
			VersionedManifestEnvelope::V2(inner) => {
				inner.share_set_approvals.push(approval);
			}
			VersionedManifestEnvelope::V1(inner) => {
				inner.share_set_approvals.push(approval);
			}
			VersionedManifestEnvelope::V0(inner) => {
				inner.share_set_approvals.push(approval);
			}
		}
		envelope
	})?;

	let ephemeral_key = state.setup_p256()?;

	let share = ephemeral_key
		.decrypt(encrypted_share)
		.map_err(|_| ProtocolError::DecryptionFailed)?;

	add_share(state, share, share_set.threshold as usize, |pair| {
		Ok(pair.public_key().to_bytes() == namespace.quorum_key)
	})
}

fn provision_v3(
	encrypted_share: &[u8],
	approval: Approval,
	manifest: &ManifestV3,
	state: &mut ProtocolState,
) -> Result<bool, ProtocolError> {
	if manifest.share_post_transport != (Transport::P256 {}) {
		return Err(ProtocolError::ShareTransportNotP256);
	}
	let public = approval.verify(&manifest.manifest_hash())?;
	let id = P256KeyId::from_public_key(&public);
	let member = ShareSetMemberV3 {
		alias: approval.member.alias,
		key_id: AnyKeyId::P256(id),
	};
	if !manifest.share_set.members.contains(&member) {
		return Err(ProtocolError::NotShareSetMember);
	}
	if state.provisioner.members.contains(&id) {
		return Ok(false);
	}

	let share = state
		.setup_p256()?
		.decrypt(encrypted_share)
		.map_err(|_| ProtocolError::DecryptionFailed)?;
	record_share_approval(
		state,
		ShareApprovalV3::P256 {
			member,
			public_key: approval.member.pub_key,
			signature: approval.signature,
		},
	)?;
	state.provisioner.members.push(id);
	let quorum_key = manifest.namespace.quorum_key;
	let threshold = usize::try_from(manifest.share_set.threshold)
		.map_err(|_| ProtocolError::InvalidShareSetThreshold)?;
	add_share(state, share, threshold, |pair| {
		derives_quorum_key(pair, quorum_key)
	})
}

pub(in crate::protocol) fn share_target(
	member: &str,
	state: &mut ProtocolState,
) -> Result<(NsmResponse, String, String), ProtocolError> {
	let member =
		member.parse().map_err(|_| ProtocolError::NotShareSetMember)?;
	let (nsm_response, ephemeral_auth_key, _) =
		attestation::current_attestation_doc(state)?;
	let now_ms = match &nsm_response {
		NsmResponse::Attestation { document } => {
			unsafe_attestation_doc_from_der(document)?.timestamp
		}
		response => return Err(attestation::unexpected_nsm_response(response)),
	};
	let targets =
		state.share_targets.as_mut().ok_or(ProtocolError::NoShareTargets)?;
	let auth = state
		.setup_keys
		.as_ref()
		.and_then(|keys| keys.auth())
		.ok_or(ProtocolError::MissingEphemeralKey)?;
	let target = targets.issue(auth, &member, now_ms)?;
	let ephemeral_auth_key =
		ephemeral_auth_key.ok_or(ProtocolError::MissingEphemeralKey)?;
	Ok((nsm_response, ephemeral_auth_key, target))
}

pub(in crate::protocol) fn post_share(
	member: &str,
	post: &SharePost<'_>,
	state: &mut ProtocolState,
) -> Result<bool, ProtocolError> {
	let member =
		member.parse().map_err(|_| ProtocolError::NotShareSetMember)?;
	let targets =
		state.share_targets.as_mut().ok_or(ProtocolError::NoShareTargets)?;
	let (share, approval) = targets.open(&member, post)?;
	let (threshold, quorum_key) = (targets.threshold, targets.quorum_key);
	record_share_approval(state, approval)?;
	add_share(state, share, threshold, |pair| {
		derives_quorum_key(pair, quorum_key)
	})
}

fn record_share_approval(
	state: &ProtocolState,
	approval: ShareApprovalV3,
) -> Result<(), ProtocolError> {
	state.handles.mutate_manifest_envelope(|mut envelope| {
		if let VersionedManifestEnvelope::V3(inner) = &mut envelope {
			inner.share_set_approvals.push(approval);
		}
		envelope
	})
}

fn add_share(
	state: &mut ProtocolState,
	share: Zeroizing<Vec<u8>>,
	threshold: usize,
	is_quorum_key: impl FnOnce(&P256Pair) -> Result<bool, ProtocolError>,
) -> Result<bool, ProtocolError> {
	state.provisioner.add_share(share)?;
	if state.provisioner.count() < threshold {
		return Ok(false);
	}

	let master_seed = state.provisioner.build()?;
	state.provisioner.clear();
	let master_seed =
		qos_p256::SecretBytes::<{ qos_p256::MASTER_SEED_LEN }>::try_from(
			&master_seed[..],
		)
		.map_err(|_| ProtocolError::IncorrectSecretLen)?;
	let pair = P256Pair::from_master_seed(&master_seed)?;
	if !is_quorum_key(&pair)? {
		return Err(ProtocolError::ReconstructionErrorIncorrectPubKey);
	}

	put_quorum_key(state, &pair)?;
	Ok(true)
}

pub(super) fn derives_quorum_key(
	pair: &P256Pair,
	quorum_key: AnyKeyId<QuorumKeyId>,
) -> Result<bool, ProtocolError> {
	Ok(match quorum_key {
		AnyKeyId::P256(id) => {
			P256KeyId::from_public_key(&pair.public_key()) == id
		}
		AnyKeyId::MlDsa87(id) => {
			let hex =
				Zeroizing::new(qos_hex::encode(&pair.to_master_seed()[..]));
			let key = QuorumSeed::from_file_contents(&hex)
				.and_then(QuorumSeed::verifying_key)
				.map_err(|_| ProtocolError::KeySetCrypto)?;
			key.id() == id
		}
	})
}

pub(super) fn put_quorum_key(
	state: &mut ProtocolState,
	pair: &P256Pair,
) -> Result<(), ProtocolError> {
	let live = state.take_pending_live_ephemeral_keys()?;
	state.setup_keys = None;
	state.share_targets = None;
	state.key_forward_target = None;
	state.handles.put_ephemeral_keys(&live)?;

	// Write the quorum key to the file system.
	// Note: it's important to do this _last_, because the enclave will
	// automatically pivot to running the Pivot App once the file exists.
	// (see `src/qos_core/src/reaper.rs`: we loop until the quorum key file exists)
	state.handles.put_quorum_key(pair)
}

#[cfg(test)]
mod test {
	use std::path::Path;

	use qos_crypto::{sha_256, shamir::shares_generate};
	use qos_nsm::mock::MockNsm;
	use qos_p256::P256Pair;
	use qos_test_primitives::PathWrapper;
	use zeroize::Zeroizing;

	use crate::{
		handles::Handles,
		protocol::{
			ProtocolError, ProtocolPhase, ProtocolState, QosHash,
			services::{
				boot::{
					Approval, Manifest, ManifestEnvelope, ManifestSet,
					Namespace, NitroConfig, PatchSet, PivotConfig,
					QuorumMember, RestartPolicy, SetupKeys, ShareSet,
					VersionedManifestEnvelope,
				},
				provision::provision,
			},
		},
	};

	struct Setup {
		quorum_pair: P256Pair,
		eph_pair: P256Pair,
		live_eph_pair: P256Pair,
		threshold: usize,
		state: ProtocolState,
		approvals: Vec<Approval>,
	}

	fn setup(
		eph_file: &Path,
		quorum_file: &Path,
		manifest_file: &Path,
	) -> Setup {
		let handles = Handles::new(
			eph_file.display().to_string(),
			quorum_file.display().to_string(),
			manifest_file.display().to_string(),
			"pivot".to_string(),
		);
		let eph_pair = P256Pair::generate().unwrap();
		let live_eph_pair = P256Pair::generate().unwrap();
		// 2) Create and write manifest with threshold and quorum key
		let quorum_pair = P256Pair::generate().unwrap();
		let threshold = 3usize;
		let pivot = b"this is a pivot binary";

		let members: Vec<_> = (0..4)
			.map(|_| P256Pair::generate().unwrap())
			.enumerate()
			.map(|(i, pair)| {
				let member = QuorumMember {
					alias: i.to_string(),
					pub_key: pair.public_key().to_bytes(),
				};

				(member, pair)
			})
			.collect();

		let manifest = Manifest {
			namespace: Namespace {
				nonce: 420,
				name: "vape-space".to_string(),
				quorum_key: quorum_pair.public_key().to_bytes(),
			},
			enclave: NitroConfig {
				pcr0: vec![4; 32],
				pcr1: vec![3; 32],
				pcr2: vec![2; 32],
				pcr3: vec![1; 32],
				aws_root_certificate: b"cert lord".to_vec(),
				qos_commit: "mock qos commit".to_string(),
			},
			pivot: PivotConfig {
				hash: sha_256(pivot),
				restart: RestartPolicy::Always,
				args: vec![],
				..Default::default()
			},
			manifest_set: ManifestSet {
				threshold: threshold.try_into().unwrap(),
				members: vec![],
			},
			share_set: ShareSet {
				threshold: threshold.try_into().unwrap(),
				members: members.clone().into_iter().map(|(m, _)| m).collect(),
			},
			patch_set: PatchSet::default(),
		};

		let approvals: Vec<_> = members
			.into_iter()
			.map(|(member, pair)| {
				let approval = Approval {
					member,
					signature: pair.sign(&manifest.qos_hash()).unwrap(),
				};

				assert!(approval.verify(&manifest.qos_hash()).is_ok());

				approval
			})
			.collect();

		let manifest_envelope = ManifestEnvelope {
			manifest,
			manifest_set_approvals: vec![],
			share_set_approvals: vec![],
		};
		handles.put_manifest_envelope(&manifest_envelope).unwrap();

		// 3) Create state with eph key and manifest
		let mut state =
			ProtocolState::new(Box::new(MockNsm::new()), handles, None);
		state.setup_keys = Some(SetupKeys::P256(eph_pair.clone()));
		state.set_pending_live_ephemeral_key(live_eph_pair.clone());
		state.transition(ProtocolPhase::WaitingForQuorumShards).unwrap();

		Setup {
			quorum_pair,
			eph_pair,
			live_eph_pair,
			threshold,
			state,
			approvals,
		}
	}

	#[test]
	fn provision_works() {
		let quorum_file = PathWrapper::from("./provision_works.quorum.key");
		let eph_file = PathWrapper::from("./provision_works.eph.key");
		let manifest_file = PathWrapper::from("./provision_works.manifest");

		let Setup {
			quorum_pair,
			eph_pair,
			live_eph_pair,
			threshold,
			mut state,
			approvals,
		} = setup(&eph_file, &quorum_file, &manifest_file);

		// 4) Create shards and encrypt them to eph key
		let quorum_key = quorum_pair.to_master_seed();
		let encrypted_shares: Vec<_> =
			shares_generate(&quorum_key[..], 4, threshold)
				.unwrap()
				.iter()
				.map(|shard| eph_pair.public_key().encrypt(shard).unwrap())
				.collect();

		// 5) For K-1 shards call provision, make sure returns false and doesn't
		// write quorum key
		for (i, share) in encrypted_shares[..threshold - 1].iter().enumerate() {
			let approval = approvals[i].clone();
			assert_eq!(provision(share, approval, &mut state), Ok(false));
			assert!(!Path::new(&*quorum_file).exists());
			assert_eq!(
				state.get_phase(),
				ProtocolPhase::WaitingForQuorumShards
			);
		}

		assert!(!Path::new(&*eph_file).exists());

		// 6) For shard K, call provision, make sure returns true and writes
		// quorum key as a ready only file
		let share = &encrypted_shares[threshold];
		let approval = approvals[threshold].clone();
		assert_eq!(provision(share, approval, &mut state), Ok(true));
		let quorum_key = std::fs::read(&*quorum_file).unwrap();

		assert_eq!(quorum_key, quorum_pair.to_master_seed_hex().as_slice());

		// Make sure the EK is persisted
		assert!(Path::new(&*eph_file).exists());

		let new_eph_key = std::fs::read(&*eph_file).unwrap();
		assert!(state.setup_keys.is_none());
		assert_eq!(new_eph_key, live_eph_pair.to_master_seed_hex().as_slice());

		// The share set approvals were recorded in the manifest envelope
		let VersionedManifestEnvelope::V1(envelope) =
			state.handles.get_manifest_envelope().unwrap()
		else {
			panic!("expected a v1 manifest envelope")
		};
		assert_eq!(envelope.share_set_approvals.len(), threshold);
	}

	#[test]
	fn provision_rejects_the_wrong_key() {
		let eph_file =
			PathWrapper::from("./provision_rejects_the_wrong_key.eph.key");
		let quorum_file =
			PathWrapper::from("./provision_rejects_the_wrong_key.quorum.key");
		let manifest_file =
			PathWrapper::from("./provision_rejects_the_wrong_key.manifest");

		let Setup { eph_pair, threshold, mut state, approvals, .. } =
			setup(&eph_file, &quorum_file, &manifest_file);

		// 4) Create shards of a RANDOM KEY and encrypt them to eph key
		let random_key = Zeroizing::new(
			P256Pair::generate().unwrap().to_master_seed().to_vec(),
		);
		let encrypted_shares: Vec<_> =
			shares_generate(&random_key, 4, threshold)
				.unwrap()
				.iter()
				.map(|shard| eph_pair.public_key().encrypt(&shard[..]).unwrap())
				.collect();

		// 5) For K-1 shards call provision, make sure returns false and doesn't
		// write quorum key
		for (i, share) in encrypted_shares[..threshold - 1].iter().enumerate() {
			let approval = approvals[i].clone();
			assert_eq!(provision(share, approval, &mut state), Ok(false));
			assert!(!Path::new(&*quorum_file).exists());
			assert_eq!(
				state.get_phase(),
				ProtocolPhase::WaitingForQuorumShards
			);
		}

		// 6) Add Kth shard of the random key
		let share = &encrypted_shares[threshold];
		let approval = approvals[threshold].clone();
		assert_eq!(
			provision(share, approval, &mut state),
			Err(ProtocolError::ReconstructionErrorIncorrectPubKey)
		);
		assert!(!Path::new(&*quorum_file).exists());
		// Note that the handler should set the state to unrecoverable error
		assert_eq!(state.get_phase(), ProtocolPhase::WaitingForQuorumShards);
	}

	#[test]
	fn provision_rejects_if_a_shard_is_invalid() {
		let eph_file = PathWrapper::from(
			"./provision_rejects_if_a_shard_is_invalid.eph.key",
		);
		let quorum_file = PathWrapper::from(
			"./provision_rejects_if_a_shard_is_invalid.quorum.key",
		);
		let manifest_file = PathWrapper::from(
			"./provision_rejects_if_a_shard_is_invalid.manifest",
		);
		let Setup {
			quorum_pair,
			eph_pair,
			threshold,
			mut state,
			approvals,
			..
		} = setup(&eph_file, &quorum_file, &manifest_file);

		// 4) Create shards and encrypt them to eph key
		let quorum_key = quorum_pair.to_master_seed();

		let encrypted_shares: Vec<_> =
			shares_generate(&quorum_key[..], 4, threshold)
				.unwrap()
				.iter()
				.map(|shard| eph_pair.public_key().encrypt(shard).unwrap())
				.collect();

		// 5) For K-1 shards call provision, make sure returns false and doesn't
		// write quorum key
		for (i, share) in encrypted_shares[..threshold - 1].iter().enumerate() {
			let approval = approvals[i].clone();
			assert_eq!(provision(share, approval, &mut state), Ok(false));
			assert!(!Path::new(&*quorum_file).exists());
			assert_eq!(
				state.get_phase(),
				ProtocolPhase::WaitingForQuorumShards
			);
		}

		// 6) Add a bogus shard as the Kth shard
		let bogus_share = &[69u8; 33];
		let encrypted_bogus_share =
			eph_pair.public_key().encrypt(bogus_share).unwrap();
		let approval = approvals[threshold].clone();
		assert_eq!(
			provision(&encrypted_bogus_share, approval, &mut state),
			Err(ProtocolError::ReconstructionErrorIncorrectPubKey)
		);
		assert!(!Path::new(&*quorum_file).exists());
		// Note that the handler should set the state to unrecoverable error
		assert_eq!(state.get_phase(), ProtocolPhase::WaitingForQuorumShards);
	}

	#[test]
	fn provisions_rejects_if_an_approval_is_invalid() {
		let eph_file = PathWrapper::from(
			"./provisions_rejects_if_an_approval_is_invalid.eph.key",
		);
		let quorum_file = PathWrapper::from(
			"./provisions_rejects_if_an_approval_is_invalid.quorum.key",
		);
		let manifest_file = PathWrapper::from(
			"./provisions_rejects_if_an_approval_is_invalid.manifest",
		);

		let Setup {
			quorum_pair,
			eph_pair,
			threshold,
			mut state,
			mut approvals,
			..
		} = setup(&eph_file, &quorum_file, &manifest_file);

		let quorum_key = quorum_pair.to_master_seed();
		let mut encrypted_shares: Vec<_> =
			shares_generate(&quorum_key[..], 4, threshold)
				.unwrap()
				.iter()
				.map(|shard| eph_pair.public_key().encrypt(shard).unwrap())
				.collect();

		let share = encrypted_shares.remove(0);
		let mut approval = approvals.remove(0);
		approval.signature =
			b"ffffffffffffffffffffffffffffffffffffffffffffff".to_vec();
		assert_eq!(
			provision(&share, approval, &mut state).unwrap_err(),
			ProtocolError::CouldNotVerifyApproval
		);
		assert!(!Path::new(&*quorum_file).exists());
		assert_eq!(state.get_phase(), ProtocolPhase::WaitingForQuorumShards);
	}

	#[test]
	fn provision_rejects_if_approval_is_not_from_share_set_member() {
		let eph_file = PathWrapper::from(
			"./provision_rejects_if_approval_is_not_from_share_set_member.eph.key",
		);
		let quorum_file = PathWrapper::from(
			"./provision_rejects_if_approval_is_not_from_share_set_member.quorum.key",
		);
		let manifest_file = PathWrapper::from(
			"./provision_rejects_if_approval_is_not_from_share_set_member.manifest",
		);

		let Setup {
			quorum_pair,
			eph_pair,
			threshold,
			mut state,
			mut approvals,
			..
		} = setup(&eph_file, &quorum_file, &manifest_file);

		let quorum_key = quorum_pair.to_master_seed();
		let mut encrypted_shares: Vec<_> =
			shares_generate(&quorum_key[..], 4, threshold)
				.unwrap()
				.iter()
				.map(|shard| eph_pair.public_key().encrypt(shard).unwrap())
				.collect();

		let manifest =
			state.handles.get_manifest_envelope().unwrap().manifest();
		let mut approval = approvals.remove(0);
		let pair = P256Pair::generate().unwrap();

		// Change the member so that are not recognized as part of the set
		approval.member.pub_key = pair.public_key().to_bytes();
		approval.signature = pair.sign(&manifest.manifest_hash()).unwrap();

		let share = encrypted_shares.remove(0);
		assert_eq!(
			provision(&share, approval, &mut state).unwrap_err(),
			ProtocolError::NotShareSetMember
		);
		assert!(!Path::new(&*quorum_file).exists());
		assert_eq!(state.get_phase(), ProtocolPhase::WaitingForQuorumShards);
	}

	#[test]
	fn provision_rejects_with_signature_error_if_approval_is_not_from_share_set_member_and_bad_signature()
	 {
		let eph_file = PathWrapper::from(
			"./provision_rejects_with_signature_error_if_approval_is_not_from_share_set_member_and_bad_signature.eph.key",
		);
		let quorum_file = PathWrapper::from(
			"./provision_rejects_with_signature_error_if_approval_is_not_from_share_set_member_and_bad_signature.quorum.key",
		);
		let manifest_file = PathWrapper::from(
			"./provision_rejects_with_signature_error_if_approval_is_not_from_share_set_member_and_bad_signature.manifest",
		);

		let Setup {
			quorum_pair,
			eph_pair,
			threshold,
			mut state,
			mut approvals,
			..
		} = setup(&eph_file, &quorum_file, &manifest_file);

		let quorum_key = quorum_pair.to_master_seed();
		let mut encrypted_shares: Vec<_> =
			shares_generate(&quorum_key[..], 4, threshold)
				.unwrap()
				.iter()
				.map(|shard| eph_pair.public_key().encrypt(shard).unwrap())
				.collect();

		let mut approval = approvals.remove(0);
		let pair = P256Pair::generate().unwrap();

		// Change the member so that are not recognized as part of the set
		approval.member.pub_key = pair.public_key().to_bytes();
		// DO NOT update the approval signature, so it doesn't match the pub key

		let share = encrypted_shares.remove(0);
		// we get an invalid signature error (not an error that they are not
		// part of the set)
		assert_eq!(
			provision(&share, approval, &mut state).unwrap_err(),
			ProtocolError::CouldNotVerifyApproval
		);
		assert!(!Path::new(&*quorum_file).exists());
		assert_eq!(state.get_phase(), ProtocolPhase::WaitingForQuorumShards);
	}
}
