//! Post-quantum JSON manifest schema (v3). The manifest names
//! keys only by typed id; the envelope carries the keys in a key table.
//!
//! Every JSON object except the `entries` map inside `workloads` is a typed
//! node: it has a required `type` member, and a parser rejects a missing or
//! unknown type and every unknown member. The `entries` map is keyed by
//! signed workload names.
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

use std::{
	collections::{BTreeMap, HashSet},
	fmt,
	str::FromStr,
};

use qos_key_set::{
	AppKeyName, KeyId, OperatorKeyId, QuorumKeyId, Signature, SigningKeyId,
	TypedKeyId, VerifyingKey, domain::MANIFEST_APPROVAL, legacy::P256KeyId,
};
use serde::{
	Deserialize, Deserializer, Serialize, Serializer, de::Error as _,
	ser::Error as _,
};
use serde_json::Value;

use super::{DnsConfig, canonical_json_hash};
use crate::protocol::{
	Hash256, ProtocolError,
	services::boot::{BridgeConfig, NitroConfig, RestartPolicy},
};
pub(crate) use key_table::KeyTable;

mod key_table;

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
#[non_exhaustive]
#[derive(
	PartialEq, Eq, Debug, Clone, Copy, serde::Serialize, serde::Deserialize,
)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Transport {
	/// The `qos_p256` envelope to the P-256 ephemeral key, as before v3.
	#[serde(rename = "hpkeP256EphP256")]
	P256 {},
	/// HPKE with ML-KEM-1024+P-384 to a one-time target signed by the ML-DSA-87
	/// ephemeral auth key.
	#[serde(rename = "hpkeMlKem1024EphMlDsa87")]
	MlKem1024P384 {},
}

/// An entry of a manifest envelope's key table.
#[non_exhaustive]
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum KeyTableEntry {
	/// An ML-DSA-87 key record.
	#[serde(rename = "coseKey")]
	CoseKey {
		/// The id of the key.
		#[serde(
			serialize_with = "key_id_node::serialize_key_id",
			deserialize_with = "key_id_node::deserialize"
		)]
		id: KeyId,
		/// The key record's CBOR bytes.
		#[serde(with = "base64url")]
		key: Vec<u8>,
	},
	/// The 130-byte `qos_p256` public key of a legacy P-256 quorum key id.
	#[serde(rename = "p256LegacyKey")]
	P256LegacyKey {
		/// The id of the key.
		#[serde(
			serialize_with = "key_id_node::serialize_key_id",
			deserialize_with = "key_id_node::deserialize"
		)]
		id: KeyId,
		/// The `qos_p256` public key bytes, in hex like the legacy
		/// `namespace.quorumKey`.
		#[serde(with = "qos_hex::serde")]
		key: Vec<u8>,
	},
}

impl<Id: SigningKeyId> From<&VerifyingKey<Id>> for KeyTableEntry {
	fn from(key: &VerifyingKey<Id>) -> Self {
		Self::CoseKey { id: *key.id().key_id(), key: key.to_cbor() }
	}
}

impl KeyTableEntry {
	/// The ID claimed by this entry.
	#[must_use]
	pub fn id(&self) -> KeyId {
		match self {
			Self::CoseKey { id, .. } | Self::P256LegacyKey { id, .. } => *id,
		}
	}
}

/// The environment of a pivot (v3): its variables sorted bytewise by name,
/// each name once.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvVars {
	/// The variables.
	pub vars: Vec<EnvVar>,
}

/// A pivot environment variable (v3).
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvVar {
	/// The variable name.
	pub name: String,
	/// The variable value.
	pub value: EnvValue,
}

/// The value of a pivot environment variable (v3).
#[non_exhaustive]
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum EnvValue {
	/// A value given in the manifest.
	#[serde(rename = "plain")]
	Plain {
		/// The value.
		value: String,
	},
}

fn serialize_node<S: Serializer>(
	tag: &str,
	fields: Result<Value, serde_json::Error>,
	serializer: S,
) -> Result<S::Ok, S::Error> {
	let mut fields = fields.map_err(S::Error::custom)?;
	let Value::Object(members) = &mut fields else {
		return Err(S::Error::custom("a typed node is a JSON object"));
	};
	members.insert("type".to_owned(), Value::from(tag));
	fields.serialize(serializer)
}

fn deserialize_node<'de, D: Deserializer<'de>, T>(
	tag: &str,
	deserializer: D,
	fields: impl FnOnce(Value) -> Result<T, serde_json::Error>,
) -> Result<T, D::Error> {
	let mut members =
		serde_json::Map::<String, Value>::deserialize(deserializer)?;
	match members.remove("type") {
		Some(Value::String(found)) if found == tag => {
			fields(Value::Object(members)).map_err(D::Error::custom)
		}
		Some(found) => Err(D::Error::custom(format_args!(
			"expected a node of type {tag}, found {found}"
		))),
		None => Err(D::Error::missing_field("type")),
	}
}

/// Implement serde for a struct whose fields derive with `remote = "Self"`,
/// as a JSON object of those fields and the member `"type": $tag`.
macro_rules! typed_node {
	($ty:ty, $tag:literal) => {
		impl Serialize for $ty {
			fn serialize<S: Serializer>(
				&self,
				serializer: S,
			) -> Result<S::Ok, S::Error> {
				serialize_node(
					$tag,
					<$ty>::serialize(self, serde_json::value::Serializer),
					serializer,
				)
			}
		}

		impl<'de> Deserialize<'de> for $ty {
			fn deserialize<D: Deserializer<'de>>(
				deserializer: D,
			) -> Result<Self, D::Error> {
				deserialize_node($tag, deserializer, <$ty>::deserialize)
			}
		}
	};
}

typed_node!(EnvVar, "envVar");
typed_node!(NamespaceV3, "namespace");
typed_node!(ManifestSetMemberV3, "operator");
typed_node!(ShareSetMemberV3, "operator");
typed_node!(ManifestSetV3, "thresholdSet");
typed_node!(ShareSetV3, "thresholdSet");
typed_node!(NitroConfigV3, "nitro");
typed_node!(WorkloadsV3, "namedWorkloads");
typed_node!(ManifestV3, "manifest");
typed_node!(ApprovalV3, "approval");
typed_node!(ManifestEnvelopeV3, "manifestEnvelope");
typed_node!(AppKeyV3, "appKey");

impl Serialize for EnvVars {
	fn serialize<S: Serializer>(
		&self,
		serializer: S,
	) -> Result<S::Ok, S::Error> {
		serialize_node(
			"envVars",
			Self::serialize(self, serde_json::value::Serializer),
			serializer,
		)
	}
}

impl<'de> Deserialize<'de> for EnvVars {
	fn deserialize<D: Deserializer<'de>>(
		deserializer: D,
	) -> Result<Self, D::Error> {
		let env = deserialize_node("envVars", deserializer, Self::deserialize)?;
		let sorted = env
			.vars
			.iter()
			.zip(env.vars.iter().skip(1))
			.all(|(previous, next)| previous.name < next.name);
		if sorted {
			Ok(env)
		} else {
			Err(D::Error::custom(
				"envVars names must be unique and sorted bytewise",
			))
		}
	}
}

/// A key id as a typed node: the type names the suite and `id` is the
/// base64url digest.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum KeyIdNode {
	#[serde(rename = "mlDsa87KeyId")]
	MlDsa87 { id: String },
	#[serde(rename = "mlKem1024P384KeyId")]
	MlKem1024P384 { id: String },
	#[serde(rename = "p256KeyId")]
	P256 { id: String },
}

/// A typed key id whose suite fixes its [`KeyIdNode`] variant.
trait ToKeyIdNode {
	fn node_key_id(&self) -> &KeyId;
}

impl ToKeyIdNode for OperatorKeyId {
	fn node_key_id(&self) -> &KeyId {
		self.key_id()
	}
}

/// A legacy P-256 ID or a role-specific ML-DSA-87 signing ID.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnyKeyId<R: SigningKeyId> {
	/// A legacy P-256 key id.
	P256(P256KeyId),
	/// An ML-DSA-87 key id.
	MlDsa87(R),
}

impl<R: SigningKeyId> fmt::Debug for AnyKeyId<R> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "AnyKeyId({self})")
	}
}

impl<R: SigningKeyId> fmt::Display for AnyKeyId<R> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::P256(id) => id.fmt(f),
			Self::MlDsa87(id) => id.fmt(f),
		}
	}
}

impl<R: SigningKeyId> FromStr for AnyKeyId<R> {
	type Err = qos_key_set::Error;

	fn from_str(text: &str) -> Result<Self, Self::Err> {
		let id: KeyId = text.parse()?;
		P256KeyId::try_from(id)
			.map(Self::P256)
			.or_else(|_| R::try_from(id).map(Self::MlDsa87))
	}
}

impl<R: SigningKeyId> ToKeyIdNode for AnyKeyId<R> {
	fn node_key_id(&self) -> &KeyId {
		match self {
			Self::P256(id) => id.key_id(),
			Self::MlDsa87(id) => id.key_id(),
		}
	}
}

mod key_id_node {
	use std::{fmt::Display, str::FromStr};

	use qos_key_set::{KeyId, alg::Suite};
	use serde::{
		Deserialize, Deserializer, Serialize, Serializer, de::Error as _,
		ser::Error as _,
	};

	use super::{KeyIdNode, ToKeyIdNode};

	pub(super) fn serialize<T: ToKeyIdNode, S: Serializer>(
		value: &T,
		serializer: S,
	) -> Result<S::Ok, S::Error> {
		serialize_key_id(value.node_key_id(), serializer)
	}

	pub(super) fn serialize_key_id<S: Serializer>(
		value: &KeyId,
		serializer: S,
	) -> Result<S::Ok, S::Error> {
		let id = qos_hex::base64url::encode(value.digest());
		let node = match value.suite() {
			Suite::MlDsa87 => KeyIdNode::MlDsa87 { id },
			Suite::MlKem1024P384Hpke => KeyIdNode::MlKem1024P384 { id },
			Suite::P256Legacy => KeyIdNode::P256 { id },
			_ => return Err(S::Error::custom("no key id node for this suite")),
		};
		node.serialize(serializer)
	}

	pub(super) fn deserialize<'de, T, D>(deserializer: D) -> Result<T, D::Error>
	where
		T: FromStr,
		T::Err: Display,
		D: Deserializer<'de>,
	{
		let (suite, id) = match KeyIdNode::deserialize(deserializer)? {
			KeyIdNode::MlDsa87 { id } => (Suite::MlDsa87, id),
			KeyIdNode::MlKem1024P384 { id } => (Suite::MlKem1024P384Hpke, id),
			KeyIdNode::P256 { id } => (Suite::P256Legacy, id),
		};
		format!("{}:{id}", suite.text_name()).parse().map_err(D::Error::custom)
	}
}

mod base64url {
	use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

	pub(super) fn serialize<S: Serializer>(
		bytes: &[u8],
		serializer: S,
	) -> Result<S::Ok, S::Error> {
		serializer.serialize_str(&qos_hex::base64url::encode(bytes))
	}

	pub(super) fn deserialize<'de, D: Deserializer<'de>>(
		deserializer: D,
	) -> Result<Vec<u8>, D::Error> {
		qos_hex::base64url::decode(&String::deserialize(deserializer)?)
			.map_err(D::Error::custom)
	}
}

mod cose_sign1 {
	use super::base64url;
	use qos_key_set::Signature;
	use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

	#[derive(serde::Serialize, serde::Deserialize)]
	#[serde(deny_unknown_fields)]
	struct Fields {
		#[serde(with = "base64url")]
		value: Vec<u8>,
	}

	pub(super) fn serialize<S: Serializer>(
		signature: &Signature,
		serializer: S,
	) -> Result<S::Ok, S::Error> {
		let fields =
			serde_json::to_value(Fields { value: signature.to_cbor() });
		super::serialize_node("coseSign1", fields, serializer)
	}

	pub(super) fn deserialize<'de, D: Deserializer<'de>>(
		deserializer: D,
	) -> Result<Signature, D::Error> {
		let fields = super::deserialize_node(
			"coseSign1",
			deserializer,
			Fields::deserialize,
		)?;
		Signature::from_cbor(&fields.value).map_err(D::Error::custom)
	}
}

mod dns_node {
	use serde::{Deserialize, Deserializer, Serializer};

	use super::DnsConfig;

	#[allow(clippy::ref_option, reason = "serde's serialize_with signature")]
	pub(super) fn serialize<S: Serializer>(
		dns: &Option<DnsConfig>,
		serializer: S,
	) -> Result<S::Ok, S::Error> {
		match dns {
			Some(dns) => super::serialize_node(
				"staticResolvers",
				serde_json::to_value(dns),
				serializer,
			),
			None => serializer.serialize_none(),
		}
	}

	pub(super) fn deserialize<'de, D: Deserializer<'de>>(
		deserializer: D,
	) -> Result<Option<DnsConfig>, D::Error> {
		super::deserialize_node(
			"staticResolvers",
			deserializer,
			DnsConfig::deserialize,
		)
		.map(Some)
	}
}

/// A namespace and its nonce (v3).
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct NamespaceV3 {
	/// The namespace name.
	pub name: String,
	/// A monotonically increasing value that orders the manifests of this
	/// namespace.
	#[serde(with = "qos_json::string_or_numeric")]
	pub nonce: u32,
	/// The quorum key id: legacy P-256 or ML-DSA-87.
	#[serde(rename = "quorumKeyId", with = "key_id_node")]
	pub quorum_key: AnyKeyId<QuorumKeyId>,
}

/// A manifest-set member (v3): an alias and an ML-DSA-87 operator key id.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestSetMemberV3 {
	/// A human readable alias. It is not authenticated.
	pub alias: String,
	/// The member's operator auth key id.
	#[serde(with = "key_id_node")]
	pub key_id: OperatorKeyId,
}

/// A share-set member (v3): an alias and an operator key id, which may be a
/// legacy P-256 id until a post-quantum genesis.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ShareSetMemberV3 {
	/// A human readable alias. It is not authenticated.
	pub alias: String,
	/// The member's key id: legacy P-256 or ML-DSA-87.
	#[serde(with = "key_id_node")]
	pub key_id: AnyKeyId<OperatorKeyId>,
}

/// The manifest set (v3): the members who approve manifests.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestSetV3 {
	/// The number of member approvals a manifest needs.
	#[serde(with = "qos_json::string_or_numeric")]
	pub threshold: u32,
	/// The members.
	pub members: Vec<ManifestSetMemberV3>,
}

/// The share set (v3): the members who hold quorum key shares.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ShareSetV3 {
	/// The number of shares that reconstruct the quorum seed.
	#[serde(with = "qos_json::string_or_numeric")]
	pub threshold: u32,
	/// The members.
	pub members: Vec<ShareSetMemberV3>,
}

/// A signed workload name, used as the key in the workloads map.
#[derive(
	Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(try_from = "String")]
pub struct WorkloadName(String);

impl WorkloadName {
	/// The name generated by the single-pivot client.
	#[must_use]
	pub fn pivot() -> Self {
		Self("pivot".into())
	}
}

impl TryFrom<String> for WorkloadName {
	type Error = &'static str;

	fn try_from(name: String) -> Result<Self, Self::Error> {
		if !(1..=63).contains(&name.len())
			|| name.starts_with('-')
			|| name.ends_with('-')
			|| !name.bytes().all(|b| {
				b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
			}) {
			return Err("invalid workload name");
		}
		Ok(Self(name))
	}
}

/// The execution configuration for one named workload.
#[non_exhaustive]
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum WorkloadV3 {
	/// A binary launched directly by QOS.
	Pivot(PivotConfigV3),
}

/// The manifest's workloads, as a `namedWorkloads` node whose `entries` map
/// is keyed by signed workload names. This release requires exactly one pivot.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadsV3 {
	entries: WorkloadEntries,
}

#[derive(PartialEq, Eq, Debug, Clone, Deserialize)]
#[serde(try_from = "BTreeMap<WorkloadName, WorkloadV3>")]
struct WorkloadEntries {
	name: WorkloadName,
	workload: WorkloadV3,
}

impl Serialize for WorkloadEntries {
	fn serialize<S: Serializer>(
		&self,
		serializer: S,
	) -> Result<S::Ok, S::Error> {
		serializer.collect_map([(&self.name, &self.workload)])
	}
}

impl TryFrom<BTreeMap<WorkloadName, WorkloadV3>> for WorkloadEntries {
	type Error = &'static str;

	fn try_from(
		workloads: BTreeMap<WorkloadName, WorkloadV3>,
	) -> Result<Self, Self::Error> {
		let mut entries = workloads.into_iter();
		match (entries.next(), entries.next()) {
			(Some((name, workload)), None) => Ok(Self { name, workload }),
			_ => Err("expected exactly one pivot workload"),
		}
	}
}

impl WorkloadsV3 {
	/// Construct a single named pivot.
	#[must_use]
	pub fn single_pivot(name: WorkloadName, pivot: PivotConfigV3) -> Self {
		Self {
			entries: WorkloadEntries {
				name,
				workload: WorkloadV3::Pivot(pivot),
			},
		}
	}

	/// The signed name of the pivot.
	#[must_use]
	pub fn name(&self) -> &str {
		&self.entries.name.0
	}

	/// The configuration of the only supported workload.
	#[must_use]
	pub fn pivot(&self) -> &PivotConfigV3 {
		let WorkloadV3::Pivot(pivot) = &self.entries.workload;
		pivot
	}
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "RestartPolicy", rename_all = "lowercase")]
enum RestartV3 {
	Never,
	Always,
}

/// Pivot binary configuration (v3).
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PivotConfigV3 {
	/// Hash of the pivot binary.
	#[serde(with = "qos_hex::serde")]
	pub hash: Hash256,
	/// Restart policy for running the pivot binary.
	#[serde(with = "RestartV3")]
	pub restart: RestartPolicy,
	/// Arguments to invoke the binary with.
	pub args: Vec<String>,
	/// Environment variables to inject into the pivot process.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub env: Option<EnvVars>,
}

/// Signed workload output policy. Neither mode changes PCR verification.
#[derive(PartialEq, Eq, Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnclaveMode {
	/// Discard workload output.
	Attested,
	/// Pipe and reprint workload output.
	Debug,
}

/// A Nitro enclave with a required signed output policy.
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(from = "NitroConfigV3", into = "NitroConfigV3")]
pub struct EnclaveV3 {
	mode: EnclaveMode,
	nitro: NitroConfig,
}

impl EnclaveV3 {
	/// Build a V3 enclave from the release measurements.
	///
	/// # Errors
	/// Returns an error if any PCR is not a SHA-384 digest.
	pub fn new(
		mode: EnclaveMode,
		nitro: NitroConfig,
	) -> Result<Self, &'static str> {
		if [&nitro.pcr0, &nitro.pcr1, &nitro.pcr2, &nitro.pcr3]
			.iter()
			.any(|pcr| pcr.len() != 48)
		{
			return Err("expected 48 bytes per Nitro PCR");
		}
		Ok(Self { mode, nitro })
	}

	/// The measurements and trust root used for attestation.
	#[must_use]
	pub fn nitro_config(&self) -> &NitroConfig {
		&self.nitro
	}

	/// The signed output policy.
	#[must_use]
	pub fn mode(&self) -> EnclaveMode {
		self.mode
	}
}

fn pcr_hex<'de, D: Deserializer<'de>>(
	deserializer: D,
) -> Result<Vec<u8>, D::Error> {
	let text = String::deserialize(deserializer)?;
	if text.len() != 96
		|| !text
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
	{
		return Err(D::Error::custom(
			"expected 96 lowercase hex characters per PCR",
		));
	}
	qos_hex::decode(&text).map_err(|_| D::Error::custom("invalid Nitro PCR"))
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
struct NitroConfigV3 {
	mode: EnclaveMode,
	#[serde(
		serialize_with = "qos_hex::serde::serialize",
		deserialize_with = "pcr_hex"
	)]
	pcr0: Vec<u8>,
	#[serde(
		serialize_with = "qos_hex::serde::serialize",
		deserialize_with = "pcr_hex"
	)]
	pcr1: Vec<u8>,
	#[serde(
		serialize_with = "qos_hex::serde::serialize",
		deserialize_with = "pcr_hex"
	)]
	pcr2: Vec<u8>,
	#[serde(
		serialize_with = "qos_hex::serde::serialize",
		deserialize_with = "pcr_hex"
	)]
	pcr3: Vec<u8>,
	#[serde(with = "qos_hex::serde")]
	aws_root_certificate: Vec<u8>,
	qos_commit: String,
}

impl From<NitroConfigV3> for EnclaveV3 {
	fn from(value: NitroConfigV3) -> Self {
		let NitroConfigV3 {
			mode,
			pcr0,
			pcr1,
			pcr2,
			pcr3,
			aws_root_certificate,
			qos_commit,
		} = value;
		Self {
			mode,
			nitro: NitroConfig {
				pcr0,
				pcr1,
				pcr2,
				pcr3,
				aws_root_certificate,
				qos_commit,
			},
		}
	}
}

impl From<EnclaveV3> for NitroConfigV3 {
	fn from(enclave: EnclaveV3) -> Self {
		let NitroConfig {
			pcr0,
			pcr1,
			pcr2,
			pcr3,
			aws_root_certificate,
			qos_commit,
		} = enclave.nitro;
		Self {
			mode: enclave.mode,
			pcr0,
			pcr1,
			pcr2,
			pcr3,
			aws_root_certificate,
			qos_commit,
		}
	}
}

// The shared BridgeConfig already writes the same wire format.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
enum BridgeConfigV3 {
	Server {
		#[serde(with = "qos_json::string_or_numeric")]
		port: u16,
		host: String,
	},
	Client {
		#[serde(with = "qos_json::string_or_numeric")]
		port: u16,
		host: Option<String>,
	},
}

fn bridges_v3<'de, D: Deserializer<'de>>(
	deserializer: D,
) -> Result<Vec<BridgeConfig>, D::Error> {
	let mut servers = HashSet::new();
	Vec::<BridgeConfigV3>::deserialize(deserializer)?
		.into_iter()
		.map(|bridge| match bridge {
			BridgeConfigV3::Server { port, host } => {
				if !servers.insert(port) {
					return Err(D::Error::custom(format_args!(
						"duplicate server port: {port}"
					)));
				}
				Ok(BridgeConfig::Server { port, host })
			}
			BridgeConfigV3::Client { port, host } => {
				Ok(BridgeConfig::Client { port, host })
			}
		})
		.collect()
}

/// The kind of an app key.
#[derive(
	PartialEq,
	Eq,
	PartialOrd,
	Ord,
	Debug,
	Clone,
	Copy,
	Serialize,
	Deserialize,
	borsh::BorshSerialize,
	borsh::BorshDeserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum AppKeyKind {
	/// An ML-DSA-87 signing key.
	Signing,
	/// An ML-KEM-1024+P-384 HPKE decryption key.
	Encryption,
}

impl AppKeyKind {
	/// The lowercase name, as in the manifest and seed file names.
	#[must_use]
	pub fn as_str(self) -> &'static str {
		match self {
			Self::Signing => "signing",
			Self::Encryption => "encryption",
		}
	}
}

/// An app key that the enclave derives from the quorum seed and hands to the
/// pivot as a seed file.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct AppKeyV3 {
	/// The key name, which with the kind selects the derivation.
	#[serde(with = "app_key_name")]
	pub name: AppKeyName,
	/// The key kind.
	pub kind: AppKeyKind,
}

mod app_key_name {
	use qos_key_set::AppKeyName;
	use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

	pub(super) fn serialize<S: Serializer>(
		name: &AppKeyName,
		serializer: S,
	) -> Result<S::Ok, S::Error> {
		serializer.serialize_str(name.as_str())
	}

	pub(super) fn deserialize<'de, D: Deserializer<'de>>(
		deserializer: D,
	) -> Result<AppKeyName, D::Error> {
		String::deserialize(deserializer)?.parse().map_err(D::Error::custom)
	}
}

fn app_keys_v3<'de, D: Deserializer<'de>>(
	deserializer: D,
) -> Result<Vec<AppKeyV3>, D::Error> {
	let keys = Vec::<AppKeyV3>::deserialize(deserializer)?;
	let sorted = keys
		.iter()
		.zip(keys.iter().skip(1))
		.all(|(a, b)| (&a.name, a.kind) < (&b.name, b.kind));
	if sorted {
		Ok(keys)
	} else {
		Err(D::Error::custom(
			"appKeys must be unique and sorted by name, then signing before encryption",
		))
	}
}

/// Post-quantum JSON manifest (v3).
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestV3 {
	/// Manifest schema version.
	pub version: ManifestVersionV3,
	/// Namespace this manifest belongs to.
	pub namespace: NamespaceV3,
	/// Workloads keyed by their signed names.
	pub workloads: WorkloadsV3,
	/// Manifest set members and threshold.
	pub manifest_set: ManifestSetV3,
	/// Share set members and threshold.
	pub share_set: ShareSetV3,
	/// How a share is posted to the enclave.
	pub share_post_transport: Transport,
	/// How the quorum key is forwarded to the enclave.
	pub key_forward_transport: Transport,
	/// Enclave hardware configuration.
	pub enclave: EnclaveV3,
	/// Bridges shared by the enclave's workloads.
	#[serde(
		default,
		skip_serializing_if = "Vec::is_empty",
		deserialize_with = "bridges_v3"
	)]
	pub bridge_config: Vec<BridgeConfig>,
	/// DNS resolver configuration for the enclave.
	#[serde(
		default,
		skip_serializing_if = "Option::is_none",
		with = "dns_node"
	)]
	pub dns: Option<DnsConfig>,
	/// App keys the enclave derives for the pivot. When any are declared, the
	/// pivot gets their seed files instead of the quorum seed.
	#[serde(
		default,
		skip_serializing_if = "Vec::is_empty",
		deserialize_with = "app_keys_v3"
	)]
	pub app_keys: Vec<AppKeyV3>,
}

impl ManifestV3 {
	/// Parse the client's bridge list with the manifest's V3 rules.
	///
	/// # Errors
	/// Rejects unknown fields, duplicate members and repeated server ports.
	pub fn parse_bridges(json: &str) -> serde_json::Result<Vec<BridgeConfig>> {
		qos_json::reject_duplicate_members(json.as_bytes())?;
		bridges_v3(&mut serde_json::Deserializer::from_str(json))
	}

	/// The SHA-256 of the manifest in QOS canonical JSON.
	#[must_use]
	pub fn manifest_hash(&self) -> Hash256 {
		canonical_json_hash(self)
	}

	/// Check that the share set can provision a standard boot: its threshold
	/// is at least one and at most the number of distinct members the share
	/// post transport accepts shares from. A [`Transport::P256 {}`] boot takes
	/// shares only from legacy P-256 members.
	///
	/// # Errors
	///
	/// Returns [`ProtocolError::InvalidShareSetThreshold`] if the threshold is
	/// zero or exceeds the distinct eligible members.
	pub(crate) fn check_share_set(&self) -> Result<(), ProtocolError> {
		let mut eligible = HashSet::new();
		for member in &self.share_set.members {
			let accepted = match self.share_post_transport {
				Transport::P256 {} => {
					matches!(member.key_id, AnyKeyId::P256(_))
				}
				Transport::MlKem1024P384 {} => true,
			};
			if accepted {
				eligible.insert(member.key_id);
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
	/// Returns [`ProtocolError::PivotEnvNotSupported`] if the pivot workload's
	/// `env` has a variable.
	pub(crate) fn check_pivot_env(&self) -> Result<(), ProtocolError> {
		if self
			.workloads
			.pivot()
			.env
			.as_ref()
			.is_none_or(|env| env.vars.is_empty())
		{
			Ok(())
		} else {
			Err(ProtocolError::PivotEnvNotSupported)
		}
	}

	/// `entries` as a key table, checked against the keys this manifest
	/// names.
	fn key_table<'a>(
		&self,
		entries: &'a [KeyTableEntry],
	) -> Result<KeyTable<'a>, ProtocolError> {
		let quorum_key_id = match self.namespace.quorum_key {
			AnyKeyId::MlDsa87(id) => Ok(id),
			AnyKeyId::P256(id) => QuorumKeyId::try_from(*id.key_id()),
		};
		let quorum_key_id =
			quorum_key_id.map_err(|_| ProtocolError::InvalidKeyTable)?;
		KeyTable::new(entries, &self.table_key_ids(), &quorum_key_id)
	}

	/// The ids of every key the key table must hold: the quorum key and the
	/// ML-DSA-87 member keys. A legacy P-256 quorum key has a `p256LegacyKey` entry instead.
	fn table_key_ids(&self) -> Vec<KeyId> {
		fn ml_dsa_id<R: SigningKeyId>(id: &AnyKeyId<R>) -> Option<KeyId> {
			match id {
				AnyKeyId::MlDsa87(id) => Some(*id.key_id()),
				AnyKeyId::P256(_) => None,
			}
		}
		std::iter::once(*self.namespace.quorum_key.node_key_id())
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
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalV3 {
	/// The approving member.
	pub member: ManifestSetMemberV3,
	/// The member's signature over the manifest hash, for
	/// `qos/manifest-approval/v1`.
	#[serde(with = "cose_sign1")]
	pub signature: Signature,
}

/// A share-set member's approval of the share it gave a boot of a
/// [`ManifestV3`], which the Node records as it takes the share.
#[non_exhaustive]
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum ShareApprovalV3 {
	/// The `Approval` a P-256 member sends with a share to a
	/// `hpkeP256EphP256` boot.
	#[serde(rename = "p256Approval")]
	P256 {
		/// The approving member.
		member: ShareSetMemberV3,
		/// The member's `qos_p256` public key.
		#[serde(with = "qos_hex::serde")]
		public_key: Vec<u8>,
		/// The member's `qos_p256` signature over the manifest hash.
		#[serde(with = "qos_hex::serde")]
		signature: Vec<u8>,
	},
	/// A share posted to a one-time target of a `hpkeMlKem1024EphMlDsa87`
	/// boot: the share-post record the member signed, which names the
	/// manifest hash, with the member key and signature as posted.
	#[serde(rename = "sharePost")]
	SharePost {
		/// The posting member.
		member: ShareSetMemberV3,
		/// The signed share-post record.
		record: String,
		/// The member key as posted.
		member_key: String,
		/// The member's signature over the record as posted.
		signature: String,
	},
}

/// A [`ManifestV3`] with its key table and approvals.
#[derive(PartialEq, Eq, Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestEnvelopeV3 {
	/// Encapsulated manifest.
	pub manifest: ManifestV3,
	/// The keys the manifest names, sorted by key id. It is outside the
	/// manifest hash: an entry is trusted only because the manifest holds its
	/// id.
	pub key_table: Vec<KeyTableEntry>,
	/// Approvals for [`Self::manifest`] from the manifest set.
	pub manifest_set_approvals: Vec<ApprovalV3>,
	/// Approvals for [`Self::manifest`] from the share set, which the Node
	/// records as it takes shares. A boot refuses an envelope that holds any.
	pub share_set_approvals: Vec<ShareApprovalV3>,
}

impl ManifestEnvelopeV3 {
	/// The key table, checked against the keys the manifest names.
	pub(crate) fn key_table(&self) -> Result<KeyTable<'_>, ProtocolError> {
		self.manifest.key_table(&self.key_table)
	}

	/// Check the key table against the manifest and verify that at least the
	/// threshold of manifest-set members approved the manifest.
	///
	/// # Errors
	///
	/// Returns [`ProtocolError::DuplicateQuorumMember`] if two manifest-set
	/// members share an alias or a key,
	/// [`ProtocolError::InvalidManifestSetThreshold`] if the threshold is zero
	/// or exceeds the members, [`ProtocolError::InvalidKeyTable`] if the key
	/// table is not sorted or does not hold exactly the keys the manifest
	/// names, [`ProtocolError::NotManifestSetMember`] if an approver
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
			verify_approval(&table, &manifest_hash, approval)?;
			if !approvers.insert(approval.member.key_id) {
				return Err(ProtocolError::DuplicateApproval);
			}
		}

		if approvers.len() < manifest_set.threshold as usize {
			return Err(ProtocolError::NotEnoughApprovals);
		}
		Ok(())
	}

	/// Keep only the approvals by manifest-set members that verify for this
	/// manifest, so approvals of other manifests in the same directory are
	/// ignored.
	///
	/// # Errors
	///
	/// Returns [`ProtocolError::InvalidKeyTable`] if the key table does not
	/// hold exactly the keys the manifest names.
	pub fn retain_valid_approvals(&mut self) -> Result<(), ProtocolError> {
		let table = self.manifest.key_table(&self.key_table)?;
		let manifest_hash = self.manifest.manifest_hash();
		let members = &self.manifest.manifest_set.members;
		self.manifest_set_approvals.retain(|approval| {
			members.contains(&approval.member)
				&& verify_approval(&table, &manifest_hash, approval).is_ok()
		});
		Ok(())
	}
}

fn verify_approval(
	table: &KeyTable<'_>,
	manifest_hash: &[u8; 32],
	approval: &ApprovalV3,
) -> Result<(), ProtocolError> {
	table
		.key(approval.member.key_id.key_id())
		.ok_or(qos_key_set::Error::KeyId)
		.and_then(|key| VerifyingKey::from_pinned(&approval.member.key_id, key))
		.and_then(|key| {
			key.verify(MANIFEST_APPROVAL, manifest_hash, &approval.signature)
		})
		.map_err(|_| ProtocolError::InvalidManifestApprovalSignature)
}
