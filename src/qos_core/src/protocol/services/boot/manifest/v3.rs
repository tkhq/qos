//! Post-quantum JSON manifest schema (v3). The manifest names
//! keys only by typed id; the envelope carries the keys in a key table.
#![cfg_attr(
	not(test),
	deny(
		clippy::unwrap_used,
		clippy::expect_used,
		clippy::panic,
		clippy::unreachable,
		clippy::todo,
		clippy::unimplemented,
		clippy::indexing_slicing,
		clippy::arithmetic_side_effects
	)
)]

use std::collections::HashSet;

use qos_key_set::{
	KeyId, KeyTable, OperatorKeyId, Signature, TypedKeyId, base64url,
	context::MANIFEST_APPROVAL,
	legacy::AnyKeyId,
	role::{Operator, Quorum, SigningRole},
};
use serde::{Deserializer, de::Error as _};
use serde_json::value::RawValue;

use super::{DnsConfig, canonical_json_hash};
use crate::protocol::{
	Hash256, ProtocolError,
	services::boot::{BridgeConfig, NitroConfig, PivotEnv, RestartPolicy},
};

/// The `version` of a [`ManifestV3`]: always `"v3"`.
#[derive(
	PartialEq, Eq, Debug, Clone, Copy, serde::Serialize, serde::Deserialize,
)]
pub enum ManifestVersionV3 {
	/// `"v3"`.
	#[serde(rename = "v3")]
	V3,
}

/// The encryption scheme the enclave accepts for a posted share or a
/// forwarded quorum key, and the kind of ephemeral key the boot commits to.
/// A manifest of an older version means [`Self::P256`] for both.
#[derive(
	PartialEq, Eq, Debug, Clone, Copy, serde::Serialize, serde::Deserialize,
)]
pub enum Transport {
	/// The `qos_p256` envelope to the P-256 ephemeral key, as before v3.
	#[serde(rename = "QOS-HPKE-P256-EPH-P256")]
	P256,
	/// HPKE with ML-KEM-1024 to a one-time target signed by the ML-DSA-87
	/// ephemeral auth key.
	#[serde(rename = "QOS-HPKE-ML-KEM-1024-EPH-ML-DSA-87")]
	MlKem1024,
}

mod display_from_str {
	use std::{fmt::Display, str::FromStr};

	use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

	pub(super) fn serialize<T: Display, S: Serializer>(
		value: &T,
		serializer: S,
	) -> Result<S::Ok, S::Error> {
		serializer.collect_str(value)
	}

	pub(super) fn deserialize<'de, T, D>(deserializer: D) -> Result<T, D::Error>
	where
		T: FromStr,
		T::Err: Display,
		D: Deserializer<'de>,
	{
		String::deserialize(deserializer)?.parse().map_err(D::Error::custom)
	}
}

fn deserialize_hash<'de, D: Deserializer<'de>>(
	deserializer: D,
) -> Result<Hash256, D::Error> {
	base64url::deserialize(deserializer)?
		.try_into()
		.map_err(|_| D::Error::custom("expected 32 bytes"))
}

/// A namespace and its nonce (v3).
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NamespaceV3 {
	/// The namespace name.
	pub name: String,
	/// A monotonically increasing value that orders the manifests of this
	/// namespace.
	#[serde(with = "qos_json::string_or_numeric")]
	pub nonce: u32,
	/// The quorum key id: legacy P-256 or ML-DSA-87.
	#[serde(with = "display_from_str")]
	pub quorum_key: AnyKeyId<Quorum>,
}

/// A manifest-set member (v3): an alias and an ML-DSA-87 operator key id.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestSetMemberV3 {
	/// A human readable alias. It is not authenticated.
	pub alias: String,
	/// The member's operator auth key id.
	#[serde(with = "display_from_str")]
	pub key_id: OperatorKeyId,
}

/// A share-set member (v3): an alias and an operator key id, which may be a
/// legacy P-256 id until a post-quantum genesis.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShareSetMemberV3 {
	/// A human readable alias. It is not authenticated.
	pub alias: String,
	/// The member's key id: legacy P-256 or ML-DSA-87.
	#[serde(with = "display_from_str")]
	pub key_id: AnyKeyId<Operator>,
}

/// The manifest set (v3): the members who approve manifests.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestSetV3 {
	/// The number of member approvals a manifest needs.
	#[serde(with = "qos_json::string_or_numeric")]
	pub threshold: u32,
	/// The members.
	pub members: Vec<ManifestSetMemberV3>,
}

/// The share set (v3): the members who hold quorum key shares.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShareSetV3 {
	/// The number of shares that reconstruct the quorum seed.
	#[serde(with = "qos_json::string_or_numeric")]
	pub threshold: u32,
	/// The members.
	pub members: Vec<ShareSetMemberV3>,
}

/// Pivot binary configuration (v3).
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PivotConfigV3 {
	/// Hash of the pivot binary.
	#[serde(
		serialize_with = "base64url::serialize",
		deserialize_with = "deserialize_hash"
	)]
	pub hash: Hash256,
	/// Restart policy for running the pivot binary.
	pub restart: RestartPolicy,
	/// Bridge host configuration for the pivot, as per-port rules.
	pub bridge_config: Vec<BridgeConfig>,
	/// Whether the enclave and pivot run in debug mode.
	pub debug_mode: bool,
	/// Arguments to invoke the binary with.
	pub args: Vec<String>,
	/// Environment variables to inject into the pivot process.
	#[serde(default, skip_serializing_if = "PivotEnv::is_empty")]
	pub env: PivotEnv,
}

/// A [`NitroConfig`] in its v3 form, with every binary value in base64url.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(remote = "NitroConfig", rename_all = "camelCase", deny_unknown_fields)]
struct NitroConfigV3 {
	/// The hash of the enclave image file.
	#[serde(with = "base64url")]
	pcr0: Vec<u8>,
	/// The hash of the Linux kernel and bootstrap.
	#[serde(with = "base64url")]
	pcr1: Vec<u8>,
	/// The hash of the application.
	#[serde(with = "base64url")]
	pcr2: Vec<u8>,
	/// The hash of the IAM role assigned to the parent EC2 instance.
	#[serde(with = "base64url")]
	pcr3: Vec<u8>,
	/// DER encoded X509 AWS root certificate.
	#[serde(with = "base64url")]
	aws_root_certificate: Vec<u8>,
	/// Reference to the commit QOS was built off of.
	qos_commit: String,
}

/// Post-quantum JSON manifest (v3).
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestV3 {
	/// Manifest schema version.
	pub version: ManifestVersionV3,
	/// Namespace this manifest belongs to.
	pub namespace: NamespaceV3,
	/// Pivot binary configuration.
	pub pivot: PivotConfigV3,
	/// Manifest set members and threshold.
	pub manifest_set: ManifestSetV3,
	/// Share set members and threshold.
	pub share_set: ShareSetV3,
	/// How a share is posted to the enclave.
	pub share_post_transport: Transport,
	/// How the quorum key is forwarded to the enclave.
	pub key_forward_transport: Transport,
	/// Enclave hardware configuration, in base64url.
	#[serde(with = "NitroConfigV3")]
	pub enclave: NitroConfig,
	/// DNS resolver configuration for the enclave.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub dns: Option<DnsConfig>,
}

impl ManifestV3 {
	/// The SHA-256 of the manifest in QOS canonical JSON.
	#[must_use]
	pub fn manifest_hash(&self) -> Hash256 {
		canonical_json_hash(self)
	}

	/// Check that the share set can provision a standard boot: its threshold
	/// is at least one and at most the number of distinct members the share
	/// post transport accepts shares from. A [`Transport::P256`] boot takes
	/// shares only from legacy P-256 members.
	///
	/// # Errors
	///
	/// Returns [`ProtocolError::InvalidShareSetThreshold`] if the threshold is
	/// zero or exceeds the distinct eligible members.
	pub fn check_share_set(&self) -> Result<(), ProtocolError> {
		let mut eligible: Vec<&AnyKeyId<Operator>> = Vec::new();
		for member in &self.share_set.members {
			let accepted = match self.share_post_transport {
				Transport::P256 => matches!(member.key_id, AnyKeyId::P256(_)),
				Transport::MlKem1024 => true,
			};
			if accepted && !eligible.contains(&&member.key_id) {
				eligible.push(&member.key_id);
			}
		}
		check_threshold(self.share_set.threshold, eligible.len())
			.ok_or(ProtocolError::InvalidShareSetThreshold)
	}

	/// Check that the pivot has no environment variables: the enclave does
	/// not yet pass them to the pivot, so a manifest must not sign values the
	/// pivot never receives.
	///
	/// # Errors
	///
	/// Returns [`ProtocolError::PivotEnvNotSupported`] if `pivot.env` is not
	/// empty.
	pub fn check_pivot_env(&self) -> Result<(), ProtocolError> {
		if self.pivot.env.is_empty() {
			Ok(())
		} else {
			Err(ProtocolError::PivotEnvNotSupported)
		}
	}

	/// The ids of every key the key table must hold: the ML-DSA-87 quorum key
	/// and member keys. Legacy P-256 keys have no JWK and no table entry.
	fn table_key_ids(&self) -> Vec<KeyId> {
		fn ml_dsa_id<R: SigningRole>(id: &AnyKeyId<R>) -> Option<KeyId> {
			match id {
				AnyKeyId::MlDsa87(id) => Some(*id.key_id()),
				AnyKeyId::P256(_) => None,
			}
		}
		ml_dsa_id(&self.namespace.quorum_key)
			.into_iter()
			.chain(self.manifest_set.members.iter().map(|m| *m.key_id.key_id()))
			.chain(
				self.share_set
					.members
					.iter()
					.filter_map(|m| ml_dsa_id(&m.key_id)),
			)
			.collect()
	}
}

/// `Some` if `threshold` is at least one and at most `members`.
fn check_threshold(threshold: u32, members: usize) -> Option<()> {
	let threshold = usize::try_from(threshold).ok()?;
	(1..=members).contains(&threshold).then_some(())
}

/// A manifest-set member's ML-DSA-87 approval of a [`ManifestV3`].
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalV3 {
	/// The approving member.
	pub member: ManifestSetMemberV3,
	/// The member's JWS over the manifest hash, for
	/// `qos/manifest-approval/v1`.
	#[serde(with = "display_from_str")]
	pub signature: Signature,
}

/// A [`ManifestV3`] with its key table and manifest-set approvals.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestEnvelopeV3 {
	/// Encapsulated manifest.
	pub manifest: ManifestV3,
	/// The JWKs of the keys the manifest names, as a QOS canonical JSON
	/// array sorted by key id. It is outside the manifest hash: an entry is
	/// trusted only because the manifest holds its id.
	pub key_table: Box<RawValue>,
	/// Approvals for [`Self::manifest`] from the manifest set.
	pub manifest_set_approvals: Vec<ApprovalV3>,
}

impl PartialEq for ManifestEnvelopeV3 {
	fn eq(&self, other: &Self) -> bool {
		self.manifest == other.manifest
			&& self.key_table.get() == other.key_table.get()
			&& self.manifest_set_approvals == other.manifest_set_approvals
	}
}

impl Eq for ManifestEnvelopeV3 {}

impl ManifestEnvelopeV3 {
	/// The key table, checked against the keys the manifest names.
	pub(crate) fn key_table(&self) -> Result<KeyTable, ProtocolError> {
		KeyTable::from_json(
			self.key_table.get().as_bytes(),
			&self.manifest.table_key_ids(),
		)
		.map_err(|_| ProtocolError::InvalidKeyTable)
	}

	/// Check the key table against the manifest and verify that at least the
	/// threshold of manifest-set members approved the manifest.
	///
	/// # Errors
	///
	/// Returns [`ProtocolError::DuplicateQuorumMember`] if two manifest-set
	/// members share an alias or a key,
	/// [`ProtocolError::InvalidManifestSetThreshold`] if the threshold is zero
	/// or exceeds the members, [`ProtocolError::InvalidKeyTable`] if
	/// the key table is not canonical or does not hold exactly the keys the
	/// manifest names, [`ProtocolError::NotManifestSetMember`] if an approver
	/// is not in the manifest set, [`ProtocolError::InvalidManifestApprovalSignature`]
	/// if an approval does not verify, [`ProtocolError::DuplicateApproval`] if
	/// a member approved twice, or [`ProtocolError::NotEnoughApprovals`] if
	/// fewer than the threshold of members approved.
	pub fn check_approvals(&self) -> Result<(), ProtocolError> {
		let manifest_set = &self.manifest.manifest_set;
		let mut aliases = HashSet::new();
		let mut ids = HashSet::new();
		for member in &manifest_set.members {
			if !aliases.insert(&member.alias) || !ids.insert(member.key_id) {
				return Err(ProtocolError::DuplicateQuorumMember);
			}
		}
		check_threshold(manifest_set.threshold, manifest_set.members.len())
			.ok_or(ProtocolError::InvalidManifestSetThreshold)?;

		let table = self.key_table()?;

		let manifest_hash = self.manifest.manifest_hash();
		let mut approvers = HashSet::new();
		for approval in &self.manifest_set_approvals {
			if !manifest_set.members.contains(&approval.member) {
				return Err(ProtocolError::NotManifestSetMember);
			}
			table
				.verifying_key::<Operator>(&approval.member.key_id)
				.and_then(|key| {
					key.verify(
						MANIFEST_APPROVAL,
						&manifest_hash,
						&approval.signature,
					)
				})
				.map_err(|_| ProtocolError::InvalidManifestApprovalSignature)?;
			if !approvers.insert(approval.member.key_id) {
				return Err(ProtocolError::DuplicateApproval);
			}
		}

		if approvers.len() < manifest_set.threshold as usize {
			return Err(ProtocolError::NotEnoughApprovals);
		}
		Ok(())
	}
}
