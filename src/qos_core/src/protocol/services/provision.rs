//! Quorum Key provisioning logic and types.
use qos_hex::base64url;
use qos_key_set::{
	Envelope, EphemeralKeys, OneTimeDecryptionKey, OperatorKeyId, QuorumKeyId,
	Signature, SignedTarget, VerifyingKey,
	domain::{SHARE_APPROVAL, SHARE_POST},
	legacy::P256KeyId,
	seed::QuorumSeed,
};
use qos_nsm::{nitro::unsafe_attestation_doc_from_der, types::NsmResponse};
use qos_p256::{P256Pair, P256Public};
use zeroize::Zeroizing;

use crate::protocol::{
	ProtocolError, ProtocolState,
	services::{
		app_keys::derive_app_keys,
		attestation,
		boot::{
			AnyKeyId, Approval, ManifestV3, ShareApprovalV3, ShareSetMemberV3,
			Transport, VersionedManifestEnvelope, encode_auth_key,
		},
	},
};

/// How long the enclave holds an unused one-time target's key after issuing
/// it, by enclave time.
pub(super) const TARGET_LIFETIME_MS: u64 = 3 * 60 * 60 * 1000;

/// The most one-time share-post targets open at once. A new target beyond
/// it evicts the oldest open target.
const MAX_OPEN_TARGETS: usize = 32;

/// The record a share-set member signs to post `envelope` to `target` for
/// the manifest with hash `manifest_hash`. An ML-DSA-87 member signs it for
/// `qos/share-approval/v1`; a legacy P-256 member signs it as is.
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

/// The one-time share-post targets of a boot whose manifest sets
/// `share_post_transport` to `hpkeMlKem1024EphMlDsa87`.
/// Each share-set member has at most one open target, and at most
/// [`MAX_OPEN_TARGETS`] are open at once. A target opens one envelope and
/// expires [`TARGET_LIFETIME_MS`] after it is issued.
pub(crate) struct ShareTargets {
	quorum_key: AnyKeyId<QuorumKeyId>,
	threshold: usize,
	manifest_hash: [u8; 32],
	slots: Vec<(ShareSetMemberV3, Slot)>,
	issued: u64,
}

enum Slot {
	Unissued,
	Open(Box<OpenTarget>),
	Posted,
}

struct OpenTarget {
	key: OneTimeDecryptionKey,
	encoded: String,
	expires_at_ms: u64,
	serial: u64,
}

impl ShareTargets {
	/// The targets for the share set of `manifest`, whose hash is
	/// `manifest_hash`.
	#[must_use]
	pub(crate) fn new(manifest: &ManifestV3, manifest_hash: [u8; 32]) -> Self {
		let slots = manifest
			.share_set
			.members
			.iter()
			.map(|m| (m.clone(), Slot::Unissued))
			.collect();
		Self {
			quorum_key: manifest.namespace.quorum_key,
			threshold: manifest.share_set.threshold as usize,
			manifest_hash,
			slots,
			issued: 0,
		}
	}

	/// Drop every open target whose deadline is at or before `now_ms`.
	pub(in crate::protocol) fn drop_expired(&mut self, now_ms: u64) {
		for (_, slot) in &mut self.slots {
			if let Slot::Open(target) = slot
				&& now_ms >= target.expires_at_ms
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

	/// The base64url CBOR signed target of `member`: the member's open target,
	/// or a new one if it has none.
	/// Issuing evicts the oldest open target past [`MAX_OPEN_TARGETS`].
	///
	/// # Errors
	///
	/// Returns [`ProtocolError::NotShareSetMember`] if `member` is not in
	/// the share set and [`ProtocolError::SharePosted`] if the member's
	/// share already opened.
	fn issue(
		&mut self,
		auth: &EphemeralKeys,
		member: &AnyKeyId<OperatorKeyId>,
		now_ms: u64,
	) -> Result<String, ProtocolError> {
		let (_, slot) = Self::slot(&mut self.slots, member)?;
		match slot {
			Slot::Posted => return Err(ProtocolError::SharePosted),
			Slot::Open(open) => return Ok(open.encoded.clone()),
			Slot::Unissued => {}
		}
		let (key, signed) = auth
			.new_target(SHARE_POST, &self.manifest_hash)
			.map_err(|_| ProtocolError::KeySetCrypto)?;
		let target = base64url::encode(&signed.to_cbor());
		let serial = self.issued;
		self.issued = self.issued.saturating_add(1);
		*slot = Slot::Open(Box::new(OpenTarget {
			key,
			encoded: target.clone(),
			expires_at_ms: now_ms.saturating_add(TARGET_LIFETIME_MS),
			serial,
		}));

		let open = self
			.slots
			.iter()
			.filter(|(_, slot)| matches!(slot, Slot::Open(_)))
			.count();
		if open > MAX_OPEN_TARGETS
			&& let Some((_, oldest)) = self
				.slots
				.iter_mut()
				.filter_map(|(_, slot)| match slot {
					Slot::Open(target) => Some((target.serial, slot)),
					_ => None,
				})
				.min_by_key(|(serial, _)| *serial)
		{
			*oldest = Slot::Unissued;
		}
		Ok(target)
	}

	/// Open the share `member` posted to their target, once `signature` by
	/// `member_key` over [`share_post_auth_record`] verifies, and return it
	/// with the member's approval of it. Any post uses up the target, and a
	/// member whose share opened gets no new target.
	///
	/// # Errors
	///
	/// Returns [`ProtocolError::NotShareSetMember`] if `member` is not in
	/// the share set, [`ProtocolError::NoShareTarget`] if the member holds no
	/// unused target, [`ProtocolError::ShareHolderUnauthenticated`] if the
	/// signature does not verify, and [`ProtocolError::DecryptionFailed`] if
	/// the envelope is not for the target, the share-post context, the
	/// manifest hash and the auth key id.
	fn open(
		&mut self,
		member: &AnyKeyId<OperatorKeyId>,
		post: &SharePost<'_>,
	) -> Result<(Share, ShareApprovalV3), ProtocolError> {
		let (holder, slot) = Self::slot(&mut self.slots, member)?;
		let open = match std::mem::replace(slot, Slot::Unissued) {
			Slot::Open(open) => open,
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
		verify_share_holder(member, post, record.as_bytes())?;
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

/// Check that `post.member_key` is the key of `member` and that
/// `post.signature` is its signature over `record`.
fn verify_share_holder(
	member: &AnyKeyId<OperatorKeyId>,
	post: &SharePost<'_>,
	record: &[u8],
) -> Result<(), ProtocolError> {
	fn unauthenticated<E>(_: E) -> ProtocolError {
		ProtocolError::ShareHolderUnauthenticated
	}
	match member {
		AnyKeyId::P256(id) => {
			let key = P256Public::from_bytes(
				&qos_hex::decode(post.member_key).map_err(unauthenticated)?,
			)
			.map_err(unauthenticated)?;
			if P256KeyId::from_public_key(&key) != *id {
				return Err(ProtocolError::ShareHolderUnauthenticated);
			}
			let signature =
				qos_hex::decode(post.signature).map_err(unauthenticated)?;
			key.verify(record, &signature).map_err(unauthenticated)
		}
		AnyKeyId::MlDsa87(id) => {
			let key = base64url::decode(post.member_key)
				.map_err(unauthenticated)
				.and_then(|key| {
					VerifyingKey::from_pinned(id, &key).map_err(unauthenticated)
				})?;
			let signature = base64url::decode(post.signature)
				.map_err(unauthenticated)
				.and_then(|signature| {
					Signature::from_cbor(&signature).map_err(unauthenticated)
				})?;
			key.verify(SHARE_APPROVAL, record, &signature)
				.map_err(unauthenticated)
		}
	}
}

type Secret = Zeroizing<Vec<u8>>;
type Share = Zeroizing<Vec<u8>>;
type Shares = Vec<Share>;

/// Shamir Secret builder.
pub(crate) struct SecretBuilder {
	shares: Shares,
	members: Vec<AnyKeyId<OperatorKeyId>>,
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

/// Provision a v3 manifest whose `share_post_transport` is
/// `hpkeP256EphP256`: the approval's P-256 key must be a share-set
/// member's key id, and the rebuilt seed must derive `namespace.quorum_key`.
/// The approval of each share taken is recorded in the envelope.
/// A member's share counts once; a retry after it is in returns `false`
/// without decrypting.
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
	let key_id = AnyKeyId::P256(P256KeyId::from_public_key(&public));
	let member = ShareSetMemberV3 { alias: approval.member.alias, key_id };
	if !manifest.share_set.members.contains(&member) {
		return Err(ProtocolError::NotShareSetMember);
	}
	if state.provisioner.members.contains(&key_id) {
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
	state.provisioner.members.push(key_id);
	let quorum_key = manifest.namespace.quorum_key;
	add_share(state, share, manifest.share_set.threshold as usize, |pair| {
		derives_quorum_key(pair, quorum_key)
	})
}

/// Return `member`'s one-time share-post target, issued at the time of the
/// setup attestation document returned beside it, with the auth key as
/// base64url of a CBOR COSE key record.
pub(in crate::protocol) fn share_target(
	member: &str,
	state: &mut ProtocolState,
) -> Result<(NsmResponse, String, String), ProtocolError> {
	let member =
		member.parse().map_err(|_| ProtocolError::NotShareSetMember)?;
	if state.share_targets.is_none() {
		return Err(ProtocolError::NoShareTargets);
	}
	let (nsm_response, ..) = attestation::current_attestation_doc(state)?;
	let now_ms = match &nsm_response {
		NsmResponse::Attestation { document } => {
			unsafe_attestation_doc_from_der(document)?.timestamp
		}
		response => {
			return Err(ProtocolError::QosAttestError(format!(
				"unexpected NSM response: {response:?}"
			)));
		}
	};
	let targets =
		state.share_targets.as_mut().ok_or(ProtocolError::NoShareTargets)?;
	let auth = state
		.setup_keys
		.as_ref()
		.and_then(|keys| keys.auth())
		.ok_or(ProtocolError::MissingEphemeralKey)?;
	let target = targets.issue(auth, &member, now_ms)?;
	Ok((nsm_response, encode_auth_key(auth.auth_key()), target))
}

/// Open the share `member` posted to their target and record its approval in
/// the envelope. Once the threshold of shares is in, rebuild the quorum seed
/// and check that its quorum key id is `namespace.quorum_key` before writing
/// the quorum key.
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

/// Add an opened share. Once `threshold` shares are in, rebuild the quorum
/// seed, check with `is_quorum_key` that it derives the quorum key and write
/// the quorum key.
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

	let pair = rebuild_quorum_key(state)?;
	if !is_quorum_key(&pair)? {
		return Err(ProtocolError::ReconstructionErrorIncorrectPubKey);
	}

	put_quorum_key(state, &pair)?;
	Ok(true)
}

/// Whether the seed of `pair` derives `quorum_key`, compared as a key id
/// of the same type.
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

/// Rebuild the quorum seed from the shares collected so far, which are
/// cleared, and derive its legacy P-256 key pair.
fn rebuild_quorum_key(
	state: &mut ProtocolState,
) -> Result<P256Pair, ProtocolError> {
	let master_seed = state.provisioner.build()?;
	state.provisioner.clear();

	let master_seed =
		qos_p256::SecretBytes::<{ qos_p256::MASTER_SEED_LEN }>::try_from(
			&master_seed[..],
		)
		.map_err(|_| ProtocolError::IncorrectSecretLen)?;
	Ok(P256Pair::from_master_seed(&master_seed)?)
}

pub(super) fn put_quorum_key(
	state: &mut ProtocolState,
	pair: &P256Pair,
) -> Result<(), ProtocolError> {
	let app_keys = match state.handles.get_manifest_envelope()? {
		VersionedManifestEnvelope::V3(envelope) => envelope.manifest.app_keys,
		_ => Vec::new(),
	};
	let app_keys = derive_app_keys(pair, &app_keys)?;
	let live = state.take_pending_live_ephemeral_keys()?;
	state.setup_keys = None;
	state.share_targets = None;
	state.key_forward_target = None;
	state.handles.put_ephemeral_keys(&live)?;

	// Write the quorum key to the file system.
	// Note: it's important to do this _last_, because the enclave will
	// automatically pivot to running the Pivot App once the file exists.
	// (see `src/qos_core/src/reaper.rs`: we loop until the quorum key file exists)
	if app_keys.is_empty() {
		return state.handles.put_quorum_key(pair);
	}
	// With app keys the pivot gets their seed files and not the quorum key,
	// which stays in memory for key forwarding.
	state.quorum_key = Some(P256Pair::from_master_seed(pair.to_master_seed())?);
	state.app_public_keys =
		Some(app_keys.iter().map(|key| key.public.clone()).collect());
	state.handles.put_app_keys(
		app_keys
			.iter()
			.map(|key| (key.file_name.as_str(), key.contents.as_str())),
	)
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
					QuorumMember, RestartPolicy, ShareSet,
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
		// 1) Generate independent setup and live keys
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
		state.setup_keys =
			Some(super::super::boot::SetupKeys::P256(eph_pair.clone()));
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

		// Only the precommitted live key reaches disk.
		let new_eph_key = std::fs::read(&*eph_file).unwrap();
		assert!(state.setup_keys.is_none());
		assert_eq!(new_eph_key, live_eph_pair.to_master_seed_hex().as_slice());

		// The share set approvals were recorded in the manifest envelope
		assert_eq!(
			state
				.handles
				.get_manifest_envelope()
				.unwrap()
				.share_set_approvals()
				.unwrap()
				.len(),
			threshold
		);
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
