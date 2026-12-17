//! Standard boot logic and types.

use std::{collections::HashSet, fmt};

use aws_nitro_enclaves_nsm_api::api::AttestationDoc;
use qos_crypto::sha_256;
use qos_key_set::{
	Envelope, EphemeralKeyId, EphemeralKeys, SignedTarget, TypedKeyId,
	VerifyingKey, domain::EncryptionDomain, seed::EphemeralSeed,
};
use qos_nsm::{
	nitro::{
		AttestError, ManifestAttestationInput, P256_PUBLIC_LEN, SetupAuth,
		verify_attestation_doc_against_manifest_auth,
		verify_attestation_doc_against_manifest_setup,
	},
	types::NsmResponse,
};
use qos_p256::{P256Pair, P256Public};
use zeroize::Zeroizing;

use crate::{
	io::bridge_ports_fit,
	protocol::{
		Hash256, ProtocolError, ProtocolState, QosHash,
		services::{attestation, provision::ShareTargets},
	},
};

pub mod env;
pub mod manifest;
pub use env::{
	MAX_PIVOT_ENV_NAME_LEN, MAX_PIVOT_ENV_VALUE_LEN, MAX_PIVOT_ENV_VARS,
	PivotEnv, PivotEnvValue, PivotEnvVarName,
};
pub use manifest::v2::{
	DnsConfig, ManifestEnvelopeV2, ManifestV2, PivotConfigV2,
};
pub use manifest::v3::{
	AnyKeyId, AppKeyKind, AppKeyV3, ApprovalV3, EnclaveMode, EnclaveV3,
	EnvValue, EnvVar, EnvVars, KeyTableEntry, ManifestEnvelopeV3,
	ManifestSetMemberV3, ManifestSetV3, ManifestV3, ManifestVersionV3,
	NamespaceV3, PivotConfigV3, ShareApprovalV3, ShareSetMemberV3, ShareSetV3,
	Transport, WorkloadName, WorkloadsV3,
};
pub use manifest::{
	ManifestBuilder, ManifestBuilderError, ManifestVersion, VersionedManifest,
	VersionedManifestEnvelope,
};

fn decode_borsh<T, U, V>(
	buf: &[u8],
	current: impl FnOnce(T) -> V,
	legacy: impl FnOnce(U) -> V,
) -> Result<V, borsh::io::Error>
where
	T: borsh::BorshDeserialize,
	U: borsh::BorshDeserialize,
{
	match (T::try_from_slice(buf), U::try_from_slice(buf)) {
		(Ok(_), Ok(_)) => {
			Err(borsh::io::Error::other("ambiguous borsh encoding"))
		}
		(Ok(value), Err(_)) => Ok(current(value)),
		(Err(_), Ok(value)) => Ok(legacy(value)),
		(Err(error), Err(_)) => Err(error),
	}
}

/// Enclave configuration specific to AWS Nitro.
#[derive(
	PartialEq,
	Eq,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct NitroConfig {
	/// The hash of the enclave image file
	#[serde(with = "qos_hex::serde")]
	pub pcr0: Vec<u8>,
	/// The hash of the Linux kernel and bootstrap
	#[serde(with = "qos_hex::serde")]
	pub pcr1: Vec<u8>,
	/// The hash of the application
	#[serde(with = "qos_hex::serde")]
	pub pcr2: Vec<u8>,
	/// The hash of the Amazon resource name (ARN) of the IAM role that's
	/// associated with the EC2 instance.
	#[serde(with = "qos_hex::serde")]
	pub pcr3: Vec<u8>,
	/// DER encoded X509 AWS root certificate
	#[serde(with = "qos_hex::serde")]
	pub aws_root_certificate: Vec<u8>,
	/// Reference to the commit QOS was built off of.
	pub qos_commit: String,
}

impl fmt::Debug for NitroConfig {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("NitroConfig")
			.field("pcr0", &qos_hex::encode(&self.pcr0))
			.field("pcr1", &qos_hex::encode(&self.pcr1))
			.field("pcr2", &qos_hex::encode(&self.pcr2))
			.field("pcr3", &qos_hex::encode(&self.pcr3))
			.field("qos_commit", &self.qos_commit)
			.finish_non_exhaustive()
	}
}

/// Policy for restarting the pivot binary.
#[derive(
	PartialEq,
	Eq,
	Clone,
	Copy,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub enum RestartPolicy {
	/// Never restart the pivot application
	#[cfg_attr(any(feature = "mock", test), default)]
	Never,
	/// Always restart the pivot application
	Always,
}

impl fmt::Debug for RestartPolicy {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Never => write!(f, "RestartPolicy::Never")?,
			Self::Always => write!(f, "RestartPolicy::Always")?,
		}
		Ok(())
	}
}

impl TryFrom<String> for RestartPolicy {
	type Error = ProtocolError;

	fn try_from(s: String) -> Result<RestartPolicy, Self::Error> {
		match s.to_ascii_lowercase().as_str() {
			"never" => Ok(Self::Never),
			"always" => Ok(Self::Always),
			_ => Err(ProtocolError::FailedToParseFromString),
		}
	}
}

/// Pivot bridge host configuration, ipv4 only
#[derive(
	PartialEq,
	Eq,
	Debug,
	Clone,
	serde::Serialize,
	serde::Deserialize,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
)]
#[serde(rename_all = "camelCase")]
#[serde(tag = "type")]
pub enum BridgeConfig {
	/// Server hosting bridge, connections go INTO the enclave app on given port and host binding
	Server {
		/// The port to listen on, matching on host and app sides
		#[serde(with = "qos_json::string_or_numeric")]
		port: u16,
		/// The host ip to listen on, use `0.0.0.0` for any
		host: String,
	},
	/// Client connecting bridge, connections go OUT of the enclave app via given port, connecting
	/// to the provided hostname. If `None` it will use the transparent protocol.
	/// *NOTE*: currently **unimplemented** and results in boot panic if set.
	Client {
		/// Port to connect to when app initiates outgoing connections.
		#[serde(with = "qos_json::string_or_numeric")]
		port: u16,
		/// Host name to connect to when app initiates outgoing connections.
		/// If `None` an internal protocol is used to determine the destination (**unimplemented**)
		#[serde(default, skip_serializing_if = "Option::is_none")]
		host: Option<String>,
	},
}

impl Default for BridgeConfig {
	fn default() -> Self {
		Self::Server {
			port: DEFAULT_APP_HOST_PORT,
			host: DEFAULT_APP_HOST_IP.into(),
		}
	}
}

impl BridgeConfig {
	/// Helper to extract port from either variant
	#[must_use]
	pub fn port(&self) -> u16 {
		match self {
			Self::Server { port, host: _ } | Self::Client { port, host: _ } => {
				*port
			}
		}
	}
}

/// Pivot binary configuration
#[derive(
	PartialEq,
	Eq,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct PivotConfig {
	/// Hash of the pivot binary, taken from the binary as a `Vec<u8>`.
	#[serde(with = "qos_hex::serde")]
	pub hash: Hash256,
	/// Restart policy for running the pivot binary.
	pub restart: RestartPolicy,
	/// Bridge host configuration for the pivot is a set of per-port rules.
	/// If set the pivot will service TCP with the provided ports and a bridge will provide the TCP -> VSOCK -> TCP streams.
	/// If not set the pivot will service VSOCK and the host side needs to be provided manually.
	pub bridge_config: Vec<BridgeConfig>,
	/// Whether we're invoking the enclave and pivot in DEBUG mode. This controls output piping.
	/// *NOTE*: this requires `DEBUG` and `LOGS` env var to be set to `true` when `qos_enclave` is running.
	pub debug_mode: bool,
	/// Arguments to invoke the binary with. Leave this empty if none are
	/// needed.
	pub args: Vec<String>,
}

/// Pivot binary configuration, original version (V0)
#[derive(
	PartialEq,
	Eq,
	Clone,
	Debug,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct PivotConfigV0 {
	/// Hash of the pivot binary, taken from the binary as a `Vec<u8>`.
	#[serde(with = "qos_hex::serde")]
	pub hash: Hash256,
	/// Restart policy for running the pivot binary.
	pub restart: RestartPolicy,
	/// Arguments to invoke the binary with. Leave this empty if none are
	/// needed.
	pub args: Vec<String>,
}

impl From<PivotConfigV0> for PivotConfig {
	fn from(value: PivotConfigV0) -> Self {
		Self {
			hash: value.hash,
			restart: value.restart,
			args: value.args,
			debug_mode: false,
			bridge_config: Vec::new(),
		}
	}
}

impl fmt::Debug for PivotConfig {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let Self { hash, restart, bridge_config: _, debug_mode: _, args } =
			self;
		f.debug_struct("PivotConfig")
			.field("hash", &qos_hex::encode(hash))
			.field("restart", restart)
			.field("args", &args.join(" "))
			.finish()
	}
}

/// A quorum member's alias and public key.
#[derive(
	PartialEq,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	Eq,
	PartialOrd,
	Ord,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct QuorumMember {
	/// A human readable alias to identify the member. The alias is not
	/// cryptographically guaranteed and thus should not be trusted without
	/// verification.
	pub alias: String,
	/// `P256Public` as bytes
	#[serde(with = "qos_hex::serde")]
	pub pub_key: Vec<u8>,
}

impl fmt::Debug for QuorumMember {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("QuorumMember")
			.field("alias", &self.alias)
			.field("pub_key", &qos_hex::encode(&self.pub_key))
			.finish()
	}
}

/// Ensure that every member has a unique alias, signing public key, and
/// encryption public key. A duplicate of any of these is a red flag that a
/// single party controls multiple members.
///
/// # Errors
///
/// Returns [`ProtocolError::DuplicateQuorumMember`] if any alias or public
/// key component appears more than once, or an error if a member's public
/// key cannot be decoded.
pub(crate) fn ensure_unique_members(
	members: &[QuorumMember],
) -> Result<(), ProtocolError> {
	let mut aliases = HashSet::new();
	let mut signing_keys = HashSet::new();
	let mut encryption_keys = HashSet::new();
	for member in members {
		let pub_key = P256Public::from_bytes(&member.pub_key)?;
		if !aliases.insert(&member.alias)
			|| !signing_keys.insert(pub_key.signing_public_key_bytes())
			|| !encryption_keys.insert(pub_key.encryption_public_key_bytes())
		{
			return Err(ProtocolError::DuplicateQuorumMember);
		}
	}
	Ok(())
}

/// The Manifest Set.
#[derive(
	PartialEq,
	Eq,
	Debug,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct ManifestSet {
	/// The threshold, K, of signatures necessary to have quorum.
	#[serde(with = "qos_json::string_or_numeric")]
	pub threshold: u32,
	/// Members composing the set. The length of this, N, must be gte to the
	/// `threshold`, K.
	pub members: Vec<QuorumMember>,
}

/// The set of share keys that can post shares.
#[derive(
	PartialEq,
	Eq,
	Debug,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct ShareSet {
	/// The threshold, K, of signatures necessary to have quorum.
	#[serde(with = "qos_json::string_or_numeric")]
	pub threshold: u32,
	/// Members composing the set. The length of this, N, must be gte to the
	/// `threshold`, K.
	pub members: Vec<QuorumMember>,
}

/// A member of a quorum set identified solely by their public key.
#[derive(
	PartialEq,
	PartialOrd,
	Ord,
	Eq,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct MemberPubKey {
	/// Public key of the member
	#[serde(with = "qos_hex::serde")]
	pub pub_key: Vec<u8>,
}

impl fmt::Debug for MemberPubKey {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("MemberPubKey")
			.field("pub_key", &qos_hex::encode(&self.pub_key))
			.finish()
	}
}

/// The set of share keys that can post shares.
#[derive(
	PartialEq,
	Eq,
	Debug,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct PatchSet {
	/// The threshold, K, of signatures necessary to have quorum.
	#[serde(with = "qos_json::string_or_numeric")]
	pub threshold: u32,
	/// Public keys of members composing the set. The length of this, N, must
	/// be gte to the `threshold`, K.
	pub members: Vec<MemberPubKey>,
}

/// A Namespace and its relative nonce.
#[derive(
	PartialEq,
	Eq,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct Namespace {
	/// The namespace. This should be unique relative to other namespaces the
	/// organization running `QuorumOs` has.
	pub name: String,
	/// A monotonically increasing value, used to identify the order in which
	/// manifests for this namespace have been created. This is used to prevent
	/// downgrade attacks - quorum members should only approve a manifest that
	/// has the highest nonce.
	#[serde(with = "qos_json::string_or_numeric")]
	pub nonce: u32,
	/// Quorum Key
	#[serde(with = "qos_hex::serde")]
	pub quorum_key: Vec<u8>,
}

impl fmt::Debug for Namespace {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("Namespace")
			.field("name", &self.name)
			.field("nonce", &self.nonce)
			.field("quorum_key", &qos_hex::encode(&self.quorum_key))
			.finish()
	}
}

/// Default port to use for host bridge in server mode
pub const DEFAULT_APP_HOST_PORT: u16 = 3000;
/// Default host ip string for host bridge in server mode
pub const DEFAULT_APP_HOST_IP: &str = "0.0.0.0";

/// The Manifest for the enclave.
/// NOTE: we currently use JSON format for storing this value.
/// Since we don't have any `HashMap` inside the `Manifest` it works out of the box.
/// If we ever do need a map inside, we should use a `BTreeMap` to ensure keys are sorted.
#[derive(
	PartialEq,
	Eq,
	Debug,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct Manifest {
	/// Namespace this manifest belongs too.
	pub namespace: Namespace,
	/// Pivot binary configuration and verifiable values.
	pub pivot: PivotConfig,
	/// Manifest Set members and threshold.
	pub manifest_set: ManifestSet,
	/// Share Set members and threshold
	pub share_set: ShareSet,
	/// Configuration and verifiable values for the enclave hardware.
	pub enclave: NitroConfig,
	/// Patch set members and threshold
	pub patch_set: PatchSet,
}

// TODO: remove this once json is the default manifest format
/// The Manifest for the enclave, backwards compatible version 0
#[derive(
	PartialEq,
	Eq,
	Debug,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct ManifestV0 {
	/// Namespace this manifest belongs too.
	pub namespace: Namespace,
	/// Pivot binary configuration and verifiable values.
	pub pivot: PivotConfigV0,
	/// Manifest Set members and threshold.
	pub manifest_set: ManifestSet,
	/// Share Set members and threshold
	pub share_set: ShareSet,
	/// Configuration and verifiable values for the enclave hardware.
	pub enclave: NitroConfig,
	/// Patch set members and threshold
	pub patch_set: PatchSet,
}

impl From<ManifestV0> for Manifest {
	fn from(old: ManifestV0) -> Self {
		Self {
			namespace: old.namespace,
			pivot: old.pivot.into(),
			manifest_set: old.manifest_set,
			share_set: old.share_set,
			enclave: old.enclave,
			patch_set: old.patch_set,
		}
	}
}

impl Manifest {
	/// Read a `Manifest` in a backwards compatible way.
	///
	/// Callers should only use this after trying to parse the current JSON
	/// schema first. This helper attempts `ManifestV0` JSON before the current
	/// type, so direct use on current JSON can silently drop newer `pivot`
	/// fields that `ManifestV0` ignores. In-tree callers avoid that by going
	/// through `read_manifest`, which tries the current `Manifest` JSON parse
	/// before falling back here.
	///
	/// # Errors
	///
	/// Returns [`borsh::io::Error`] if deserialization fails for both the
	/// current and legacy formats.
	pub fn try_from_slice_compat(buf: &[u8]) -> Result<Self, borsh::io::Error> {
		// try old version with json format
		if let Ok(v0) = serde_json::from_slice::<ManifestV0>(buf) {
			return Ok(v0.into());
		}

		decode_borsh(
			buf,
			|manifest| manifest,
			|manifest: ManifestV0| manifest.into(),
		)
	}
}

/// An approval by a Quorum Member.
#[derive(
	PartialEq,
	Eq,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct Approval {
	/// Quorum Member's signature.
	#[serde(with = "qos_hex::serde")]
	pub signature: Vec<u8>,
	/// Description of the Quorum Member
	pub member: QuorumMember,
}

impl fmt::Debug for Approval {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("Approval")
			.field("signature", &qos_hex::encode(&self.signature))
			.field("member", &self.member)
			.finish()
	}
}

impl Approval {
	/// Verify that the approval is a valid a signature for the given `msg`.
	pub(crate) fn verify(
		&self,
		msg: &[u8],
	) -> Result<P256Public, ProtocolError> {
		let pub_key = P256Public::from_bytes(&self.member.pub_key)?;

		if pub_key.verify(msg, &self.signature).is_ok() {
			Ok(pub_key)
		} else {
			Err(ProtocolError::CouldNotVerifyApproval)
		}
	}
}

/// [`Manifest`] with accompanying [`Approval`]s.
#[derive(
	PartialEq,
	Eq,
	Debug,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct ManifestEnvelope {
	/// Encapsulated manifest.
	pub manifest: Manifest,
	/// Approvals for [`Self::manifest`] from the manifest set.
	pub manifest_set_approvals: Vec<Approval>,
	///  Approvals for [`Self::manifest`] from the share set. This is primarily
	/// used to audit what share holders provisioned the quorum key.
	pub share_set_approvals: Vec<Approval>,
}

/// [`ManifestV0`] with accompanying [`Approval`]s.
#[derive(
	PartialEq,
	Eq,
	Debug,
	Clone,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
#[cfg_attr(any(feature = "mock", test), derive(Default))]
pub struct ManifestEnvelopeV0 {
	/// Encapsulated manifest.
	pub manifest: ManifestV0,
	/// Approvals for [`Self::manifest`] from the manifest set.
	pub manifest_set_approvals: Vec<Approval>,
	///  Approvals for [`Self::manifest`] from the share set. This is primarily
	/// used to audit what share holders provisioned the quorum key.
	pub share_set_approvals: Vec<Approval>,
}

impl ManifestEnvelope {
	/// Check if the encapsulated manifest has K valid approvals from the
	/// manifest approval set.
	///
	/// # Errors
	///
	/// Returns [`ProtocolError::InvalidManifestApproval`] if a signature is
	/// invalid, [`ProtocolError::NotManifestSetMember`] if an approver is
	/// not in the manifest set, [`ProtocolError::DuplicateApproval`] if a
	/// member has more than one approval, or
	/// [`ProtocolError::NotEnoughApprovals`] if fewer than the threshold
	/// number of members approved.
	pub fn check_approvals(&self) -> Result<(), ProtocolError> {
		ensure_unique_members(&self.manifest.manifest_set.members)?;

		let manifest_hash = self.manifest.qos_hash();
		let mut uniq_members = HashSet::new();
		for approval in &self.manifest_set_approvals {
			let member_pub_key =
				P256Public::from_bytes(&approval.member.pub_key)?;

			// Ensure that this is a valid signature from the member
			let is_valid_signature = member_pub_key
				.verify(&manifest_hash, &approval.signature)
				.is_ok();
			if !is_valid_signature {
				return Err(ProtocolError::InvalidManifestApproval(
					approval.clone(),
				));
			}

			// Ensure that this member belongs to the manifest set
			if !self.manifest.manifest_set.members.contains(&approval.member) {
				return Err(ProtocolError::NotManifestSetMember);
			}

			// Ensure that the member only has 1 approval. We already checked
			// at the top of this function that each member has a unique
			// signing key, so hashing the full member record is sufficient.
			// Note that we don't include the signature in this check because
			// the signature is malleable. i.e. there could be two different
			// signatures per member.
			if !uniq_members.insert(approval.member.qos_hash()) {
				return Err(ProtocolError::DuplicateApproval);
			}
		}

		// Ensure that there are at least threshold unique members who approved
		if uniq_members.len() < self.manifest.manifest_set.threshold as usize {
			return Err(ProtocolError::NotEnoughApprovals);
		}

		Ok(())
	}
	/// Read a `ManifestEnvelope` from a `u8` buffer, in a backwards
	/// compatible way.
	///
	/// # Errors
	///
	/// Returns [`borsh::io::Error`] if deserialization fails for both the
	/// current and legacy formats.
	pub fn try_from_slice_compat(buf: &[u8]) -> Result<Self, borsh::io::Error> {
		decode_borsh(
			buf,
			|envelope| envelope,
			|old: ManifestEnvelopeV0| Self {
				manifest: Manifest::from(old.manifest),
				manifest_set_approvals: old.manifest_set_approvals,
				share_set_approvals: old.share_set_approvals,
			},
		)
	}
}

/// Setup key requirements selected by the approved transports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EphemeralKinds {
	/// Both transports use P-256.
	P256,
	/// Both transports use hybrid encryption.
	Hybrid,
	/// The transports use different schemes.
	Both,
}

impl EphemeralKinds {
	/// The setup keys required by the manifest.
	#[must_use]
	pub fn of(manifest: &VersionedManifestEnvelope) -> Self {
		match manifest.transports() {
			(Transport::P256 {}, Transport::P256 {}) => Self::P256,
			(Transport::MlKem1024P384 {}, Transport::MlKem1024P384 {}) => {
				Self::Hybrid
			}
			_ => Self::Both,
		}
	}

	/// Split the setup attestation into the P-256 key and the auth ID record.
	#[must_use]
	pub fn split_public_key(self, bytes: &[u8]) -> (&[u8], &[u8]) {
		match self {
			Self::P256 => (bytes, &[]),
			Self::Hybrid => (&[], bytes),
			Self::Both => bytes.split_at(P256_PUBLIC_LEN.min(bytes.len())),
		}
	}

	/// Verify PCR16 and, for hybrid boots, the setup auth key ID in PCR19.
	///
	/// # Errors
	///
	/// Returns [`AttestError`] if validation fails.
	pub fn verify_setup_attestation(
		self,
		attestation_doc: &AttestationDoc,
		expected: ManifestAttestationInput<'_>,
	) -> Result<(), AttestError> {
		let bytes = attestation_doc
			.public_key
			.as_deref()
			.ok_or(AttestError::MissingPubKey)?;
		let valid = match self {
			Self::P256 => bytes.len() == P256_PUBLIC_LEN,
			Self::Hybrid => bytes.len() < P256_PUBLIC_LEN,
			Self::Both => bytes.len() > P256_PUBLIC_LEN,
		};
		if !valid {
			return Err(AttestError::InvalidPubKey);
		}
		if self == Self::P256 {
			verify_attestation_doc_against_manifest_setup(
				attestation_doc,
				expected,
			)
		} else {
			verify_attestation_doc_against_manifest_auth::<SetupAuth>(
				attestation_doc,
				expected,
			)
		}
	}
}

/// Why [`encrypt_to_attested_target`] refused an enclave's target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestedTargetError {
	/// The attestation document's `user_data` is not the approved manifest
	/// hash.
	UserData,
	/// The attested key ID, the auth key or the target failed a
	/// `qos_key_set` check, or encryption failed.
	KeySet(qos_key_set::Error),
}

impl From<qos_key_set::Error> for AttestedTargetError {
	fn from(err: qos_key_set::Error) -> Self {
		Self::KeySet(err)
	}
}

/// Run the sender checks on an enclave's one-time target and encrypt
/// `plaintext` to it for `domain`.
///
/// Extract `attested_key_id` from a verified setup document with
/// [`EphemeralKinds::split_public_key`].
/// `attested_user_data` is that document's `user_data`. `auth_key` is the
/// ephemeral auth key record received beside it.
///
/// # Errors
///
/// Returns [`AttestedTargetError::UserData`] if `attested_user_data` is
/// not `manifest_hash`, and [`AttestedTargetError::KeySet`] if
/// `attested_key_id` is not an ephemeral key ID, `auth_key` is not
/// the key record of its auth key id, or the target does not verify for
/// `domain` and `manifest_hash`.
pub fn encrypt_to_attested_target(
	attested_key_id: &[u8],
	attested_user_data: &[u8],
	auth_key: &[u8],
	target: &SignedTarget,
	domain: EncryptionDomain,
	manifest_hash: &Hash256,
	plaintext: &[u8],
) -> Result<Envelope, AttestedTargetError> {
	if attested_user_data != manifest_hash {
		return Err(AttestedTargetError::UserData);
	}
	let auth_id = EphemeralKeyId::from_cbor(attested_key_id)?;
	let auth_key = VerifyingKey::from_pinned(&auth_id, auth_key)?;
	Ok(target.verify(&auth_key, domain, manifest_hash)?.encrypt(plaintext)?)
}

/// Provisioning keys stay in protocol memory until handoff or failure.
pub(crate) enum SetupKeys {
	P256(P256Pair),
	Hybrid(EphemeralKeys),
	Both { p256: P256Pair, auth: EphemeralKeys },
}

impl SetupKeys {
	fn generate(kinds: EphemeralKinds) -> Result<Self, ProtocolError> {
		Ok(match kinds {
			EphemeralKinds::P256 => Self::P256(P256Pair::generate()?),
			EphemeralKinds::Hybrid => Self::Hybrid(
				EphemeralKeys::generate()
					.map_err(|_| ProtocolError::KeySetCrypto)?,
			),
			EphemeralKinds::Both => Self::Both {
				p256: P256Pair::generate()?,
				auth: EphemeralKeys::generate()
					.map_err(|_| ProtocolError::KeySetCrypto)?,
			},
		})
	}

	pub(crate) fn p256(&self) -> Option<&P256Pair> {
		match self {
			Self::Hybrid(_) => None,
			Self::P256(key) | Self::Both { p256: key, .. } => Some(key),
		}
	}

	pub(crate) fn auth(&self) -> Option<&EphemeralKeys> {
		match self {
			Self::P256(_) => None,
			Self::Hybrid(key) | Self::Both { auth: key, .. } => Some(key),
		}
	}

	pub(crate) fn commitment(&self) -> Vec<u8> {
		ephemeral_commitment(
			self.p256().map(P256Pair::public_key).as_ref(),
			self.auth().map(EphemeralKeys::auth_key),
		)
	}
}

/// Live keys are committed at boot and published after provisioning.
pub(crate) struct LiveKeys {
	pub(crate) p256: P256Pair,
	pub(crate) auth: Option<(Zeroizing<String>, EphemeralKeys)>,
}

impl LiveKeys {
	fn generate(v3: bool) -> Result<Self, ProtocolError> {
		let p256 = P256Pair::generate()?;
		let auth = v3
			.then(|| {
				let mut seed = qos_p256::SecretBytes::<32>::zeroed();
				getrandom::fill(&mut seed[..]).map_err(|_| {
					ProtocolError::FailedToGenerateEphemeralSeed
				})?;
				let hex = Zeroizing::new(qos_hex::encode(&seed[..]));
				let file =
					Zeroizing::new(["eph-seed-v1:", hex.as_str()].concat());
				let keys = EphemeralSeed::from_file_contents(&file)
					.and_then(EphemeralKeys::from_seed)
					.map_err(|_| ProtocolError::KeySetCrypto)?;
				Ok::<_, ProtocolError>((file, keys))
			})
			.transpose()?;
		Ok(Self { p256, auth })
	}
}

/// Attested keys in P-256 then auth ID order.
pub(crate) fn ephemeral_commitment(
	p256: Option<&P256Public>,
	auth: Option<&VerifyingKey<EphemeralKeyId>>,
) -> Vec<u8> {
	let mut committed = p256.map(P256Public::to_bytes).unwrap_or_default();
	if let Some(key) = auth {
		committed.extend(key.id().to_cbor());
	}
	committed
}

/// An ephemeral auth key as base64url of its CBOR COSE key record.
pub(crate) fn encode_auth_key(key: &VerifyingKey<EphemeralKeyId>) -> String {
	qos_hex::base64url::encode(&key.to_cbor())
}

/// Reject a client bridge when `client_bridges` is false, since the enclave
/// could never start it, and a server bridge on a port the enclave cannot
/// bridge.
fn check_bridge_support(
	manifest_envelope: &VersionedManifestEnvelope,
	client_bridges: bool,
) -> Result<(), ProtocolError> {
	let bridges = match manifest_envelope {
		VersionedManifestEnvelope::V3(e) => &e.manifest.bridge_config,
		VersionedManifestEnvelope::V2(e) => &e.manifest.pivot.bridge_config,
		VersionedManifestEnvelope::V1(e) => &e.manifest.pivot.bridge_config,
		VersionedManifestEnvelope::V0(_) => return Ok(()),
	};
	let has_client =
		bridges.iter().any(|b| matches!(b, BridgeConfig::Client { .. }));
	if has_client && !client_bridges {
		return Err(ProtocolError::EgressNotSupported);
	}
	// The reaper bridges each server port with a one-stream pool.
	if bridges.iter().any(|b| {
		matches!(b, BridgeConfig::Server { port, .. } if !bridge_ports_fit(1, *port))
	}) {
		return Err(ProtocolError::BridgePortOutOfRange);
	}
	Ok(())
}

pub(in crate::protocol::services) fn put_manifest_and_pivot(
	state: &mut ProtocolState,
	manifest_envelope: &VersionedManifestEnvelope,
	pivot: &[u8],
) -> Result<(NsmResponse, Hash256), ProtocolError> {
	// 1. Check signatures over the manifest envelope.
	manifest_envelope.check_approvals()?;
	if manifest_envelope.has_share_set_approvals() {
		return Err(ProtocolError::BadShareSetApprovals);
	}
	if let VersionedManifestEnvelope::V3(envelope) = manifest_envelope {
		envelope.manifest.check_pivot_env()?;
	}
	check_bridge_support(manifest_envelope, state.client_bridges)?;
	let actual_hash = sha_256(pivot);
	let expected_hash = *manifest_envelope.pivot_hash();
	if actual_hash != expected_hash {
		return Err(ProtocolError::InvalidPivotHash {
			expected: qos_hex::encode(&expected_hash),
			actual: qos_hex::encode(&actual_hash),
		});
	}

	// 2. Generate the setup keys and the post-provision live keys.
	let kinds = EphemeralKinds::of(manifest_envelope);
	let setup_ephemeral_keys = SetupKeys::generate(kinds)?;
	let live_ephemeral_keys = LiveKeys::generate(matches!(
		manifest_envelope,
		VersionedManifestEnvelope::V3(_)
	))?;
	let setup_ephemeral_public_key = setup_ephemeral_keys.commitment();
	let live_ephemeral_public_key =
		live_ephemeral_keys.p256.public_key().to_bytes();
	let manifest_hash = manifest_envelope.manifest_hash();

	// 3. Finalize PCR state before publishing boot files.
	let (setup, setup_auth_id) =
		kinds.split_public_key(&setup_ephemeral_public_key);
	let live_auth_id = live_ephemeral_keys
		.auth
		.as_ref()
		.map(|(_, keys)| keys.auth_key().id().to_cbor());
	attestation::lock_manifest_commitment_pcr_bank(
		&*state.attestor,
		&manifest_hash,
		setup,
		&live_ephemeral_public_key,
		(!setup_auth_id.is_empty()).then_some(setup_auth_id),
		live_auth_id.as_deref(),
	)?;

	state.set_pending_live_ephemeral_keys(live_ephemeral_keys);
	state.setup_keys = Some(setup_ephemeral_keys);
	state.handles.put_pivot(pivot)?;
	state.handles.put_manifest_envelope(manifest_envelope)?;

	// 4. Make an attestation request, placing the manifest hash in the
	// `user_data` field and the committed ephemeral value in the
	// `public_key` field.
	let nsm_response = attestation::get_post_boot_attestation_doc(
		&*state.attestor,
		setup_ephemeral_public_key,
		manifest_hash.to_vec(),
		None,
	);

	// 5. Return the NSM Response containing COSE Sign1 encoded attestation
	// document.
	Ok((nsm_response, manifest_hash))
}

pub(in crate::protocol) fn boot_standard(
	state: &mut ProtocolState,
	manifest_envelope: impl Into<VersionedManifestEnvelope>,
	pivot: &[u8],
) -> Result<(NsmResponse, Option<String>), ProtocolError> {
	let manifest_envelope = manifest_envelope.into();
	if let VersionedManifestEnvelope::V3(envelope) = &manifest_envelope {
		envelope.manifest.check_share_set()?;
	}
	let (nsm_response, manifest_hash) =
		put_manifest_and_pivot(state, &manifest_envelope, pivot)?;
	let auth = state.setup_keys.as_ref().and_then(|keys| keys.auth());
	let ephemeral_auth_key = auth.map(|keys| encode_auth_key(keys.auth_key()));
	if let VersionedManifestEnvelope::V3(envelope) = &manifest_envelope
		&& envelope.manifest.share_post_transport
			== (Transport::MlKem1024P384 {})
	{
		state.share_targets =
			Some(ShareTargets::new(&envelope.manifest, manifest_hash));
	}
	Ok((nsm_response, ephemeral_auth_key))
}

#[cfg(test)]
mod test {
	use std::path::Path;

	use qos_key_set::{
		OperatorKeys, domain::MANIFEST_APPROVAL, seed::OperatorSeed,
	};
	use qos_nsm::nitro;
	use qos_nsm::{
		NsmProvider,
		mock::MockNsm,
		nitro::AttestError,
		types::{NsmRequest, NsmResponse},
	};
	use qos_test_primitives::PathWrapper;

	use super::*;
	use crate::{handles::Handles, protocol::msg::ProtocolMsg};

	struct RaceCheckingNsm {
		inner: MockNsm,
		handles: Handles,
	}

	impl RaceCheckingNsm {
		fn new(handles: Handles) -> Self {
			Self { inner: MockNsm::new(), handles }
		}
	}

	impl NsmProvider for RaceCheckingNsm {
		fn nsm_process_request(&self, request: NsmRequest) -> NsmResponse {
			if matches!(
				request,
				NsmRequest::ExtendPCR { .. } | NsmRequest::LockPCRs { .. }
			) {
				assert!(self.handles.quorum_key_exists());
				assert!(!self.handles.pivot_exists());
				assert!(!self.handles.manifest_envelope_exists());
			}

			self.inner.nsm_process_request(request)
		}

		fn timestamp_ms(&self) -> Result<u64, AttestError> {
			self.inner.timestamp_ms()
		}
	}

	fn get_manifest() -> (Manifest, Vec<(P256Pair, QuorumMember)>, Vec<u8>) {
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

		let member_with_keys = vec![
			(member1_pair, quorum_members.first().unwrap().clone()),
			(member2_pair, quorum_members.get(1).unwrap().clone()),
			(member3_pair, quorum_members.get(2).unwrap().clone()),
		];

		let manifest = Manifest {
			namespace: Namespace {
				nonce: 420,
				name: "vape lord".to_string(),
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
				hash: sha_256(&pivot),
				restart: RestartPolicy::Always,
				args: vec![],
				..Default::default()
			},
			manifest_set: ManifestSet { threshold: 2, members: quorum_members },
			share_set: ShareSet { threshold: 2, members: vec![] },
			..Default::default()
		};

		(manifest, member_with_keys, pivot)
	}

	fn stable_quorum_member(alias: &str, byte: u8) -> QuorumMember {
		QuorumMember { alias: alias.to_string(), pub_key: vec![byte; 33] }
	}

	fn mixed_public_key(
		encryption_pair: &P256Pair,
		signing_pair: &P256Pair,
	) -> Vec<u8> {
		let encryption_key = encryption_pair.public_key().to_bytes();
		let signing_key = signing_pair.public_key().to_bytes();
		let component_len = encryption_key.len() / 2;

		encryption_key[..component_len]
			.iter()
			.chain(&signing_key[component_len..])
			.copied()
			.collect()
	}

	fn stable_pivot_config_v0() -> PivotConfigV0 {
		PivotConfigV0 {
			hash: [2; 32],
			restart: RestartPolicy::Always,
			args: vec!["--flag".to_string(), "value".to_string()],
		}
	}

	fn stable_pivot_config() -> PivotConfig {
		PivotConfig {
			hash: [2; 32],
			restart: RestartPolicy::Always,
			bridge_config: vec![BridgeConfig::Server {
				port: 3000,
				host: "127.0.0.1".to_string(),
			}],
			debug_mode: true,
			args: vec!["--flag".to_string(), "value".to_string()],
		}
	}

	fn stable_manifest_v0() -> ManifestV0 {
		ManifestV0 {
			namespace: Namespace {
				nonce: 7,
				name: "stable-namespace".to_string(),
				quorum_key: vec![1; 33],
			},
			pivot: stable_pivot_config_v0(),
			manifest_set: ManifestSet {
				threshold: 2,
				members: vec![
					stable_quorum_member("manifest-a", 3),
					stable_quorum_member("manifest-b", 4),
				],
			},
			share_set: ShareSet {
				threshold: 1,
				members: vec![stable_quorum_member("share-a", 5)],
			},
			enclave: NitroConfig {
				pcr0: vec![6; 48],
				pcr1: vec![7; 48],
				pcr2: vec![8; 48],
				pcr3: vec![9; 48],
				aws_root_certificate: b"stable-aws-root".to_vec(),
				qos_commit: "stable-qos-commit".to_string(),
			},
			patch_set: PatchSet {
				threshold: 1,
				members: vec![MemberPubKey { pub_key: vec![10; 33] }],
			},
		}
	}

	fn stable_manifest() -> Manifest {
		stable_manifest_v0().into()
	}

	fn stable_approval(alias: &str, key_byte: u8, sig_byte: u8) -> Approval {
		Approval {
			signature: vec![sig_byte; 64],
			member: stable_quorum_member(alias, key_byte),
		}
	}

	fn assert_borsh_encoding(
		value: &impl borsh::BorshSerialize,
		expected_len: usize,
		expected_sha256: &str,
	) {
		let bytes = borsh::to_vec(value).unwrap();

		assert_eq!(bytes.len(), expected_len);
		assert_eq!(qos_hex::encode(&sha_256(&bytes)), expected_sha256);
	}

	#[test]
	fn manifest_hash() {
		let (manifest, _members, _pivot) = get_manifest();

		let hashes: Vec<_> = (0..10).map(|_| manifest.qos_hash()).collect();
		let is_valid = (1..10).all(|i| hashes[i] == hashes[0]);
		assert!(is_valid);
	}

	#[test]
	fn manifest_v0_borsh_encoding_is_stable() {
		assert_borsh_encoding(
			&stable_manifest_v0(),
			576,
			"02dd10dd6ac1fd1da5543b37b0284e110b0e1848346900c42081187375112e16",
		);
	}

	#[test]
	fn pivot_config_v0_borsh_encoding_is_stable() {
		assert_borsh_encoding(
			&stable_pivot_config_v0(),
			56,
			"e1caec9ed88847524e5eaec24fa822b7171f06d5962245fe8e3bcfbe39e373e3",
		);
	}

	#[test]
	fn pivot_config_borsh_encoding_is_stable() {
		assert_borsh_encoding(
			&stable_pivot_config(),
			77,
			"b0926ecb535f6113d439a83e6df930f6e87bf30bb29c142815ee2949390aa424",
		);
	}

	#[test]
	fn manifest_borsh_encoding_is_stable() {
		assert_borsh_encoding(
			&stable_manifest(),
			581,
			"742855f098e7019ae4240d598eb43559bf50c7516191a4c97d492a38dab81944",
		);
	}

	#[test]
	fn manifest_envelope_v0_borsh_encoding_is_stable() {
		let envelope = ManifestEnvelopeV0 {
			manifest: stable_manifest_v0(),
			manifest_set_approvals: vec![stable_approval("manifest-a", 3, 11)],
			share_set_approvals: vec![stable_approval("share-a", 5, 12)],
		};

		assert_borsh_encoding(
			&envelope,
			819,
			"ef6b23a2f7b5c4cb34176b50073dd751459d2e4d2cf6c51c9f3c4c1aecef623b",
		);
	}

	#[test]
	fn manifest_envelope_borsh_encoding_is_stable() {
		let envelope = ManifestEnvelope {
			manifest: stable_manifest(),
			manifest_set_approvals: vec![stable_approval("manifest-a", 3, 11)],
			share_set_approvals: vec![stable_approval("share-a", 5, 12)],
		};

		assert_borsh_encoding(
			&envelope,
			824,
			"96d19327512720fb33c0c737d7ba068de7e234749f222c1d92529dc23e993a67",
		);
	}

	fn v3_envelope(
		pivot: &[u8],
		(share_post_transport, key_forward_transport): (Transport, Transport),
	) -> ManifestEnvelopeV3 {
		let operator = OperatorKeys::from_seed(
			OperatorSeed::from_file_contents(&format!(
				"op-seed-v1:{}",
				qos_hex::encode(&[1; 32])
			))
			.unwrap(),
		)
		.unwrap();
		let quorum_public = P256Pair::generate().unwrap().public_key();
		let quorum_key =
			qos_key_set::legacy::P256KeyId::from_public_key(&quorum_public);
		let share_holder = qos_key_set::legacy::P256KeyId::from_public_key(
			&P256Pair::generate().unwrap().public_key(),
		);
		let member = ManifestSetMemberV3 {
			alias: "operator".to_string(),
			key_id: operator.auth_key().id(),
		};
		let manifest = ManifestV3 {
			version: ManifestVersionV3::V3,
			namespace: NamespaceV3 {
				name: "pq".to_string(),
				nonce: 1,
				quorum_key: AnyKeyId::P256(quorum_key),
			},
			workloads: WorkloadsV3::single_pivot(
				WorkloadName::pivot(),
				PivotConfigV3 {
					hash: sha_256(pivot),
					restart: RestartPolicy::Never,
					args: vec![],
					env: None,
				},
			),
			bridge_config: vec![],
			manifest_set: ManifestSetV3 {
				threshold: 1,
				members: vec![member.clone()],
			},
			share_set: ShareSetV3 {
				threshold: 1,
				members: vec![ShareSetMemberV3 {
					alias: "holder".to_string(),
					key_id: AnyKeyId::P256(share_holder),
				}],
			},
			share_post_transport,
			key_forward_transport,
			enclave: EnclaveV3::new(
				EnclaveMode::Attested,
				stable_manifest_v0().enclave,
			)
			.unwrap(),
			dns: None,
			app_keys: vec![],
		};
		let signature = operator
			.sign(MANIFEST_APPROVAL, &manifest.manifest_hash())
			.unwrap();
		let mut key_table = vec![
			KeyTableEntry::from(operator.auth_key()),
			KeyTableEntry::P256LegacyKey {
				id: *qos_key_set::TypedKeyId::key_id(&quorum_key),
				key: quorum_public.to_bytes(),
			},
		];
		key_table.sort_by_key(|entry| {
			qos_hex::base64url::encode(entry.id().digest())
		});
		ManifestEnvelopeV3 {
			key_table,
			manifest_set_approvals: vec![ApprovalV3 { member, signature }],
			manifest,
			share_set_approvals: vec![],
		}
	}

	#[test]
	fn v3_client_bridges_pass_with_egress() {
		let mut envelope =
			v3_envelope(b"pivot", (Transport::P256 {}, Transport::P256 {}));
		envelope.manifest.bridge_config =
			vec![BridgeConfig::Client { port: 443, host: None }];
		assert_eq!(check_bridge_support(&envelope.into(), true), Ok(()));
	}

	#[test]
	fn v3_commits_only_the_required_setup_keys_and_both_live_keys() {
		let (p256, ml_kem) = (Transport::P256 {}, Transport::MlKem1024P384 {});
		let pivot = b"v3 pivot".to_vec();
		for (transports, auth) in [
			((p256, p256), false),
			((ml_kem, ml_kem), true),
			((p256, ml_kem), true),
			((ml_kem, p256), true),
		] {
			let name = format!("boot_v3_{transports:?}");
			let ephemeral_file = PathWrapper::from(format!("{name}.eph.key"));
			let seed_file = PathWrapper::from(format!("{name}.eph-auth.key"));
			let manifest_file = PathWrapper::from(format!("{name}.manifest"));
			let pivot_file = PathWrapper::from(format!("{name}.pivot"));
			let handles = Handles::new(
				ephemeral_file.display().to_string(),
				"quorum_key".to_string(),
				manifest_file.display().to_string(),
				pivot_file.display().to_string(),
			);
			let mut state =
				ProtocolState::new(Box::new(MockNsm::new()), handles, None);
			let envelope = v3_envelope(&pivot, transports);
			let manifest_hash = envelope.manifest.manifest_hash();

			let request = ProtocolMsg::BootStandardRequest {
				manifest_envelope: Box::new(envelope.into()),
				pivot: pivot.clone(),
			};
			let response = state.handle_msg_response(&request);

			let boot_auth_key = match response {
				ProtocolMsg::BootStandardResponse {
					nsm_response: NsmResponse::Attestation { .. },
				} => None,
				ProtocolMsg::BootStandardAuthResponse {
					nsm_response: NsmResponse::Attestation { .. },
					ephemeral_auth_key,
				} => Some(ephemeral_auth_key),
				response => {
					panic!("{transports:?}: unexpected response {response:?}")
				}
			};
			assert!(!ephemeral_file.exists());
			assert!(!seed_file.exists());
			let setup = state.setup_keys.as_ref().unwrap();
			let auth_key = setup.auth().map(EphemeralKeys::auth_key);
			assert_eq!(auth_key.is_some(), auth);
			assert_eq!(setup.p256().is_some(), transports != (ml_kem, ml_kem));
			let locked_pcr = |index| {
				let NsmResponse::DescribePCR { data, lock: true } = state
					.attestor
					.nsm_process_request(NsmRequest::DescribePCR { index })
				else {
					panic!("expected locked PCR{index}")
				};
				data
			};
			let expected = setup.p256().map_or(
				nitro::MANIFEST_COMMITMENT_INITIAL_PCR,
				|pair| {
					nitro::expected_manifest_commitment_pcr::<nitro::Setup>(
						&manifest_hash,
						&pair.public_key().to_bytes(),
					)
					.unwrap()
				},
			);
			assert_ne!(locked_pcr(20), nitro::MANIFEST_COMMITMENT_INITIAL_PCR);
			assert_eq!(locked_pcr(16), expected, "{transports:?}");
			if let Some(key) = &auth_key {
				let auth_id = key.id().to_cbor();
				let expected =
					nitro::expected_auth_commitment_pcr::<SetupAuth>(
						&manifest_hash,
						&auth_id,
					)
					.unwrap();
				assert_eq!(locked_pcr(19), expected);
			} else {
				assert_eq!(
					locked_pcr(19),
					nitro::MANIFEST_COMMITMENT_INITIAL_PCR
				);
			}
			let expected_auth_key =
				auth_key.map(|key| qos_hex::base64url::encode(&key.to_cbor()));
			assert_eq!(boot_auth_key, expected_auth_key, "{transports:?}");

			let retry_auth_key = match state
				.handle_msg_response(&ProtocolMsg::LiveAttestationDocRequest)
			{
				ProtocolMsg::LiveAttestationDocResponse { .. } => None,
				ProtocolMsg::LiveAttestationDocAuthResponse {
					ephemeral_auth_key,
					..
				} => Some(ephemeral_auth_key),
				_ => panic!(
					"{transports:?}: unexpected live attestation response"
				),
			};
			assert_eq!(retry_auth_key, expected_auth_key, "{transports:?}");
		}
	}

	#[test]
	fn boot_standard_accepts_approved_manifest() {
		let (manifest, members, pivot) = get_manifest();

		let manifest_envelope = {
			let manifest_hash = manifest.qos_hash();
			let approvals = members
				.into_iter()
				.map(|(pair, member)| Approval {
					signature: pair.sign(&manifest_hash).unwrap(),
					member,
				})
				.collect();

			ManifestEnvelope {
				manifest,
				manifest_set_approvals: approvals,
				share_set_approvals: vec![],
			}
		};

		let pivot_file =
			"boot_standard_accepts_approved_manifest.pivot".to_string();
		let ephemeral_file =
			"boot_standard_accepts_approved_manifest_eph.secret".to_string();
		let manifest_file =
			"boot_standard_accepts_approved_manifest.manifest".to_string();
		let handles = Handles::new(
			ephemeral_file.clone(),
			"quorum_key".to_string(),
			manifest_file.clone(),
			pivot_file.clone(),
		);
		let mut protocol_state =
			ProtocolState::new(Box::new(MockNsm::new()), handles.clone(), None);

		let _nsm_resposne =
			boot_standard(&mut protocol_state, &manifest_envelope, &pivot)
				.unwrap();

		assert!(Path::new(&pivot_file).exists());
		assert!(!Path::new(&ephemeral_file).exists());

		assert_eq!(
			handles.get_manifest_envelope().unwrap(),
			VersionedManifestEnvelope::V1(manifest_envelope)
		);

		std::fs::remove_file(pivot_file).unwrap();

		std::fs::remove_file(manifest_file).unwrap();
	}

	#[test]
	fn boot_standard_locks_pcrs_before_publishing_pivot_start_files() {
		let (manifest, members, pivot) = get_manifest();

		let manifest_envelope = {
			let manifest_hash = manifest.qos_hash();
			let approvals = members
				.into_iter()
				.map(|(pair, member)| Approval {
					signature: pair.sign(&manifest_hash).unwrap(),
					member,
				})
				.collect();

			ManifestEnvelope {
				manifest,
				manifest_set_approvals: approvals,
				share_set_approvals: vec![],
			}
		};

		let pivot_file = PathWrapper::from(
			"boot_standard_locks_pcrs_before_publishing.pivot",
		);
		let ephemeral_file = PathWrapper::from(
			"boot_standard_locks_pcrs_before_publishing_eph.secret",
		);
		let quorum_file = PathWrapper::from(
			"boot_standard_locks_pcrs_before_publishing_quorum.secret",
		);
		let manifest_file = PathWrapper::from(
			"boot_standard_locks_pcrs_before_publishing.manifest",
		);
		let handles = Handles::new(
			ephemeral_file.display().to_string(),
			quorum_file.display().to_string(),
			manifest_file.display().to_string(),
			pivot_file.display().to_string(),
		);
		handles.put_quorum_key(&P256Pair::generate().unwrap()).unwrap();

		let attestor = RaceCheckingNsm::new(handles.clone());
		let mut protocol_state =
			ProtocolState::new(Box::new(attestor), handles.clone(), None);

		boot_standard(&mut protocol_state, &manifest_envelope, &pivot).unwrap();

		assert!(handles.pivot_exists());
		assert!(handles.manifest_envelope_exists());
	}

	#[test]
	fn boot_standard_rejects_manifest_if_not_enough_approvals() {
		let (manifest, members, pivot) = get_manifest();

		let manifest_envelope = {
			let manifest_hash = manifest.qos_hash();
			let approvals = members
				[0usize..manifest.manifest_set.threshold as usize - 1]
				.iter()
				.map(|(pair, member)| Approval {
					signature: pair.sign(&manifest_hash).unwrap(),
					member: member.clone(),
				})
				.collect();

			ManifestEnvelope {
				manifest,
				manifest_set_approvals: approvals,
				share_set_approvals: vec![],
			}
		};

		let pivot_file =
			"boot_standard_rejects_manifest_if_not_enough_approvals.pivot"
				.to_string();
		let ephemeral_file =
			"boot_standard_rejects_manifest_if_not_enough_approvals.secret"
				.to_string();
		let manifest_file =
			"boot_standard_rejects_manifest_if_not_enough_approvals.manifest"
				.to_string();
		let handles = Handles::new(
			ephemeral_file.clone(),
			"quorum_key".to_string(),
			manifest_file,
			pivot_file,
		);
		let mut protocol_state =
			ProtocolState::new(Box::new(MockNsm::new()), handles.clone(), None);

		let nsm_resposne =
			boot_standard(&mut protocol_state, &manifest_envelope, &pivot);

		assert!(!handles.manifest_envelope_exists());
		assert!(!handles.pivot_exists());
		assert!(!Path::new(&ephemeral_file).exists());
		assert!(nsm_resposne.is_err());
	}

	#[test]
	fn boot_standard_rejects_unapproved_manifest() {
		let (manifest, members, pivot) = get_manifest();

		let manifest_envelope = {
			let approvals = members
				.into_iter()
				.map(|(_pair, member)| Approval {
					signature: vec![0, 0],
					member,
				})
				.collect();

			ManifestEnvelope {
				manifest,
				manifest_set_approvals: approvals,
				share_set_approvals: vec![],
			}
		};

		let pivot_file =
			"boot_standard_rejects_unapproved_manifest.pivot".to_string();
		let ephemeral_file =
			"boot_standard_rejects_unapproved_manifest.secret".to_string();
		let manifest_file =
			"boot_standard_rejects_unapproved_manifest.manifest".to_string();
		let handles = Handles::new(
			ephemeral_file.clone(),
			"quorum_key".to_string(),
			manifest_file,
			pivot_file,
		);
		let mut protocol_state =
			ProtocolState::new(Box::new(MockNsm::new()), handles.clone(), None);

		let nsm_resposne =
			boot_standard(&mut protocol_state, &manifest_envelope, &pivot);

		assert!(!handles.manifest_envelope_exists());
		assert!(!handles.pivot_exists());
		assert!(!Path::new(&ephemeral_file).exists());
		assert!(nsm_resposne.is_err());
	}

	#[test]
	fn boot_standard_rejects_manifest_envelope_with_share_set_approvals() {
		let (manifest, members, pivot) = get_manifest();

		let manifest_envelope = {
			let manifest_hash = manifest.qos_hash();
			let mut approvals: Vec<_> = members
				.into_iter()
				.map(|(pair, member)| Approval {
					signature: pair.sign(&manifest_hash).unwrap(),
					member,
				})
				.collect();

			ManifestEnvelope {
				manifest,
				manifest_set_approvals: approvals.clone(),
				share_set_approvals: vec![approvals.remove(0)],
			}
		};

		let pivot_file = PathWrapper::from(
			"boot_standard_rejects_manifest_envelope_with_share_set_approvals.pivot",
		);
		let ephemeral_file = PathWrapper::from(
			"boot_standard_rejects_manifest_envelope_with_share_set_approvals_eph.secret",
		);
		let manifest_file = PathWrapper::from(
			"boot_standard_rejects_manifest_envelope_with_share_set_approvals.manifest",
		);

		let handles = Handles::new(
			ephemeral_file.display().to_string(),
			"quorum_key".to_string(),
			manifest_file.display().to_string(),
			pivot_file.display().to_string(),
		);
		let mut protocol_state =
			ProtocolState::new(Box::new(MockNsm::new()), handles, None);

		let error =
			boot_standard(&mut protocol_state, &manifest_envelope, &pivot)
				.unwrap_err();

		assert_eq!(error, ProtocolError::BadShareSetApprovals);

		assert!(!Path::new(&*pivot_file).exists());
		assert!(!Path::new(&*ephemeral_file).exists());
		assert!(!Path::new(&*manifest_file).exists());
	}

	#[test]
	fn boot_standard_rejects_approval_from_non_manifest_set_member() {
		let (manifest, members, pivot) = get_manifest();

		let manifest_envelope = {
			let manifest_hash = manifest.qos_hash();
			let mut approvals: Vec<_> = members
				.into_iter()
				.map(|(pair, member)| Approval {
					signature: pair.sign(&manifest_hash).unwrap(),
					member,
				})
				.collect();

			// Change a member so that are not recognized as part of the
			// manifest set.
			let approval = approvals.get_mut(0).unwrap();
			let pair = P256Pair::generate().unwrap();
			approval.member.pub_key = pair.public_key().to_bytes();
			approval.signature = pair.sign(&manifest.qos_hash()).unwrap();

			ManifestEnvelope {
				manifest,
				manifest_set_approvals: approvals.clone(),
				share_set_approvals: vec![],
			}
		};

		let pivot_file = PathWrapper::from(
			"boot_standard_rejects_approval_from_non_manifest_set_member.pivot",
		);
		let ephemeral_file = PathWrapper::from(
			"boot_standard_rejects_approval_from_non_manifest_set_member.secret",
		);
		let manifest_file = PathWrapper::from(
			"boot_standard_rejects_approval_from_non_manifest_set_member.manifest",
		);

		let handles = Handles::new(
			ephemeral_file.display().to_string(),
			"quorum_key".to_string(),
			manifest_file.display().to_string(),
			pivot_file.display().to_string(),
		);
		let mut protocol_state =
			ProtocolState::new(Box::new(MockNsm::new()), handles, None);

		let error =
			boot_standard(&mut protocol_state, &manifest_envelope, &pivot)
				.unwrap_err();

		assert_eq!(error, ProtocolError::NotManifestSetMember);

		assert!(!Path::new(&*pivot_file).exists());
		assert!(!Path::new(&*ephemeral_file).exists());
		assert!(!Path::new(&*manifest_file).exists());
	}

	#[test]
	fn check_approvals_rejects_duplicates() {
		let (manifest, members, ..) = get_manifest();

		let manifest_envelope = {
			let manifest_hash = manifest.qos_hash();
			// Just make 1 approval
			let mut approvals: Vec<_> = members[..1]
				.iter()
				.cloned()
				.map(|(pair, member)| Approval {
					signature: pair.sign(&manifest_hash).unwrap(),
					member,
				})
				.collect();

			// Duplicate the approval and add it
			let duplicate_approval = approvals[0].clone();
			approvals.push(duplicate_approval);

			ManifestEnvelope {
				manifest,
				manifest_set_approvals: approvals.clone(),
				share_set_approvals: vec![],
			}
		};

		let err = manifest_envelope.check_approvals().unwrap_err();
		assert_eq!(err, ProtocolError::DuplicateApproval);
	}

	#[test]
	fn ensure_unique_members_rejects_shared_components() {
		let pair_a = P256Pair::generate().unwrap();
		let pair_b = P256Pair::generate().unwrap();
		let pair_c = P256Pair::generate().unwrap();
		let member = |alias: &str, pub_key: Vec<u8>| QuorumMember {
			alias: alias.to_string(),
			pub_key,
		};

		let distinct = vec![
			member("a", pair_a.public_key().to_bytes()),
			member("b", pair_b.public_key().to_bytes()),
		];
		assert!(ensure_unique_members(&distinct).is_ok());

		let duplicate_sets = [
			// Same alias
			vec![
				member("a", pair_a.public_key().to_bytes()),
				member("a", pair_b.public_key().to_bytes()),
			],
			// Same public key under different aliases
			vec![
				member("a", pair_a.public_key().to_bytes()),
				member("b", pair_a.public_key().to_bytes()),
			],
			// Same signing component
			vec![
				member("a", mixed_public_key(&pair_b, &pair_a)),
				member("b", mixed_public_key(&pair_c, &pair_a)),
			],
			// Same encryption component
			vec![
				member("a", mixed_public_key(&pair_a, &pair_b)),
				member("b", mixed_public_key(&pair_a, &pair_c)),
			],
		];
		for members in duplicate_sets {
			assert_eq!(
				ensure_unique_members(&members).unwrap_err(),
				ProtocolError::DuplicateQuorumMember
			);
		}
	}

	#[test]
	fn check_approvals_rejects_same_key_under_different_aliases() {
		let (mut manifest, members, ..) = get_manifest();

		let (pair, member) = &members[0];
		let alias_a = QuorumMember {
			alias: "alias-a".to_string(),
			pub_key: member.pub_key.clone(),
		};
		let alias_b = QuorumMember {
			alias: "alias-b".to_string(),
			pub_key: member.pub_key.clone(),
		};
		manifest.manifest_set = ManifestSet {
			threshold: 2,
			members: vec![alias_a.clone(), alias_b.clone()],
		};

		let manifest_hash = manifest.qos_hash();
		let signature = pair.sign(&manifest_hash).unwrap();

		let manifest_envelope = ManifestEnvelope {
			manifest,
			manifest_set_approvals: vec![
				Approval { signature: signature.clone(), member: alias_a },
				Approval { signature, member: alias_b },
			],
			share_set_approvals: vec![],
		};

		let err = manifest_envelope.check_approvals().unwrap_err();
		assert_eq!(err, ProtocolError::DuplicateQuorumMember);
	}

	#[test]
	fn try_from_slice_compat_works() {
		let bytes = std::fs::read("./fixtures/old_manifest").unwrap();

		let manifest = Manifest::try_from_slice_compat(&bytes).unwrap();

		assert_eq!(manifest.namespace.name, "quit-coding-to-vape");
		assert_eq!(manifest.pivot.bridge_config.len(), 0);
	}

	#[derive(Clone, Copy)]
	struct SenderInputs<'a> {
		key_id: &'a [u8],
		user_data: &'a [u8],
		auth_key: &'a [u8],
		target: &'a SignedTarget,
		domain: EncryptionDomain,
		manifest_hash: &'a Hash256,
	}

	impl SenderInputs<'_> {
		fn encrypt(self) -> Result<Envelope, AttestedTargetError> {
			encrypt_to_attested_target(
				self.key_id,
				self.user_data,
				self.auth_key,
				self.target,
				self.domain,
				self.manifest_hash,
				b"share",
			)
		}
	}

	fn ephemeral_keys(hex: &str) -> EphemeralKeys {
		EphemeralKeys::from_seed(
			EphemeralSeed::from_file_contents(&format!("eph-seed-v1:{hex}"))
				.unwrap(),
		)
		.unwrap()
	}

	#[test]
	fn a_sender_encrypts_only_to_a_target_its_attestation_and_manifest_approve()
	{
		use qos_key_set::{
			Error,
			domain::{KEY_FORWARD, SHARE_POST},
		};

		let manifest_hash = sha_256(b"manifest");
		let enclave = ephemeral_keys(&"00".repeat(32));
		let id = enclave.auth_key().id();
		let p256_id = qos_key_set::legacy::P256KeyId::from_public_key(
			&P256Pair::from_master_seed(&[0; 32]).unwrap().public_key(),
		);
		let auth_id = id.to_cbor();
		let auth = enclave.auth_key().to_cbor();
		let (one_time, target) =
			enclave.new_target(SHARE_POST, &manifest_hash).unwrap();
		let base = SenderInputs {
			key_id: &auth_id,
			user_data: &manifest_hash,
			auth_key: &auth,
			target: &target,
			domain: SHARE_POST,
			manifest_hash: &manifest_hash,
		};
		let envelope = base.encrypt().unwrap();
		assert_eq!(one_time.decrypt(&envelope).unwrap().as_slice(), b"share");

		let other_hash = sha_256(b"other manifest");
		let p256 = p256_id.to_cbor();
		let operator = OperatorKeys::from_seed(
			OperatorSeed::from_file_contents(&format!(
				"op-seed-v1:{}",
				"01".repeat(32)
			))
			.unwrap(),
		)
		.unwrap();
		let operator_id = operator.auth_key().id().to_cbor();
		let operator_key = operator.auth_key().to_cbor();
		let (_, other_target) = ephemeral_keys(&"01".repeat(32))
			.new_target(SHARE_POST, &manifest_hash)
			.unwrap();

		for (i, (inputs, error)) in [
			(SenderInputs { key_id: b"\xff", ..base }, Error::Cbor.into()),
			(SenderInputs { key_id: &[0x80], ..base }, Error::Schema.into()),
			(SenderInputs { key_id: &p256, ..base }, Error::KeyId.into()),
			(
				SenderInputs { key_id: &operator_id, ..base },
				Error::KeyId.into(),
			),
			(
				SenderInputs { auth_key: &operator_key, ..base },
				Error::KeyId.into(),
			),
			(
				SenderInputs {
					user_data: &other_hash,
					key_id: b"\xff",
					..base
				},
				AttestedTargetError::UserData,
			),
			(
				SenderInputs { user_data: &manifest_hash[..31], ..base },
				AttestedTargetError::UserData,
			),
			(
				SenderInputs { target: &other_target, ..base },
				Error::Signature.into(),
			),
			(
				SenderInputs { domain: KEY_FORWARD, ..base },
				Error::Target.into(),
			),
			(
				SenderInputs {
					user_data: &other_hash,
					manifest_hash: &other_hash,
					..base
				},
				Error::Target.into(),
			),
		]
		.into_iter()
		.enumerate()
		{
			assert_eq!(inputs.encrypt(), Err(error), "check {i}");
		}
	}
}
