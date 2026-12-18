//! Post-quantum JSON manifest schema (v3), with keys named by typed id.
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
	fmt, iter,
	str::FromStr,
};

use qos_key_set::{
	Error as KeySetError, KeyId, OperatorKeyId, QuorumKeyId, Signature,
	SigningKeyId, TypedKeyId, VerifyingKey, domain::MANIFEST_APPROVAL,
	legacy::P256KeyId,
};
use serde::{
	Deserialize, Deserializer, Serialize, Serializer, de::Error as _,
	ser::Error as _,
};
use serde_json::{Map, Value};

use super::{DnsConfig, canonical_json_hash};
use crate::protocol::{
	Hash256, ProtocolError,
	services::boot::{BridgeConfig, NitroConfig, RestartPolicy},
};
use key_table::KeyTable;

mod key_table;

/// The `version` of a [`ManifestV3`].
#[derive(PartialEq, Eq, Debug, Clone, Copy, Serialize, Deserialize)]
pub enum ManifestVersionV3 {
	/// `"v3"`.
	#[serde(rename = "v3")]
	V3,
}

/// The encryption for a posted share or forwarded quorum key.
#[non_exhaustive]
#[derive(PartialEq, Eq, Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Transport {
	/// The `qos_p256` envelope to the P-256 ephemeral key.
	#[serde(rename = "hpkeP256EphP256")]
	P256 {},
	/// HPKE ML-KEM-1024+P-384 to a one-time target signed by the auth key.
	#[serde(rename = "hpkeMlKem1024EphMlDsa87")]
	MlKem1024P384 {},
}

/// An entry of a manifest envelope's key table.
#[non_exhaustive]
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum KeyTableEntry {
	/// An ML-DSA-87 key record.
	#[serde(rename = "coseKey")]
	CoseKey {
		/// The id of the key.
		#[serde(with = "key_id_node")]
		id: KeyId,
		/// The key record's CBOR bytes.
		#[serde(with = "base64url")]
		key: Vec<u8>,
	},
	/// The 130-byte `qos_p256` public key of a legacy P-256 quorum key id.
	#[serde(rename = "p256LegacyKey")]
	P256LegacyKey {
		/// The id of the key.
		#[serde(with = "key_id_node")]
		id: KeyId,
		/// Hex `qos_p256` public key bytes.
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

/// A pivot environment (v3), sorted bytewise by unique name.
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvVars {
	#[serde(deserialize_with = "sorted_env_vars")]
	vars: Vec<EnvVar>,
}

impl EnvVars {
	/// The environment, or `None` unless names are unique and sorted bytewise.
	#[must_use]
	pub fn new(vars: Vec<EnvVar>) -> Option<Self> {
		vars.iter()
			.zip(vars.iter().skip(1))
			.all(|(previous, next)| previous.name < next.name)
			.then_some(Self { vars })
	}

	/// The variables.
	#[must_use]
	pub fn vars(&self) -> &[EnvVar] {
		&self.vars
	}
}

/// A pivot environment variable (v3).
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvVar {
	/// The variable name.
	pub name: String,
	/// The variable value.
	pub value: EnvValue,
}

/// The value of a pivot environment variable (v3).
#[non_exhaustive]
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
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
	let mut members = Map::<String, Value>::deserialize(deserializer)?;
	match members.remove("type") {
		Some(Value::String(found)) if found == tag => {
			fields(Value::Object(members)).map_err(D::Error::custom)
		}
		Some(_) => {
			Err(D::Error::custom(format_args!("expected a node of type {tag}")))
		}
		None => Err(D::Error::missing_field("type")),
	}
}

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

typed_node!(EnvVars, "envVars");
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

fn sorted_env_vars<'de, D: Deserializer<'de>>(
	deserializer: D,
) -> Result<Vec<EnvVar>, D::Error> {
	EnvVars::new(Vec::<EnvVar>::deserialize(deserializer)?)
		.map(|env| env.vars)
		.ok_or_else(|| {
			D::Error::custom("envVars names must be unique and sorted bytewise")
		})
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum KeyIdNode {
	#[serde(rename = "mlDsa87KeyId")]
	MlDsa87 { id: String },
	#[serde(rename = "mlKem1024P384KeyId")]
	MlKem1024P384 { id: String },
	#[serde(rename = "p256KeyId")]
	P256 { id: String },
}

trait ToKeyIdNode {
	fn node_key_id(&self) -> &KeyId;
}

impl ToKeyIdNode for KeyId {
	fn node_key_id(&self) -> &KeyId {
		self
	}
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
	type Err = KeySetError;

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

	use qos_key_set::alg::Suite;
	use serde::{
		Deserialize, Deserializer, Serialize, Serializer, de::Error as _,
		ser::Error as _,
	};

	use super::{KeyIdNode, ToKeyIdNode};

	pub(super) fn serialize<T: ToKeyIdNode, S: Serializer>(
		value: &T,
		serializer: S,
	) -> Result<S::Ok, S::Error> {
		let value = value.node_key_id();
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
	use serde::{
		Deserialize, Deserializer, Serialize, Serializer, de::Error as _,
	};

	#[derive(Serialize, Deserialize)]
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

	#[expect(clippy::ref_option, reason = "serde's serialize_with signature")]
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
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct NamespaceV3 {
	/// The namespace name.
	pub name: String,
	/// Orders the manifests of this namespace; raised on every change.
	#[serde(with = "qos_json::string_or_numeric")]
	pub nonce: u32,
	/// The quorum key id: legacy P-256 or ML-DSA-87.
	#[serde(rename = "quorumKeyId", with = "key_id_node")]
	pub quorum_key: AnyKeyId<QuorumKeyId>,
}

/// A manifest-set member (v3).
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestSetMemberV3 {
	/// A human readable alias. It is not authenticated.
	pub alias: String,
	/// The member's operator auth key id.
	#[serde(with = "key_id_node")]
	pub key_id: OperatorKeyId,
}

/// A share-set member (v3), legacy P-256 or ML-DSA-87.
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ShareSetMemberV3 {
	/// A human readable alias. It is not authenticated.
	pub alias: String,
	/// The member's key id: legacy P-256 or ML-DSA-87.
	#[serde(with = "key_id_node")]
	pub key_id: AnyKeyId<OperatorKeyId>,
}

/// The manifest set (v3): the members who approve manifests.
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestSetV3 {
	/// The number of member approvals a manifest needs.
	#[serde(with = "qos_json::string_or_numeric")]
	pub threshold: u32,
	/// The members.
	pub members: Vec<ManifestSetMemberV3>,
}

/// The share set (v3): the members who hold quorum key shares.
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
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

#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
enum WorkloadV3 {
	Pivot(PivotConfigV3),
}

/// The manifest's workloads: exactly one pivot, keyed by signed name.
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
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
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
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
					return Err(D::Error::custom("duplicate server port"));
				}
				Ok(BridgeConfig::Server { port, host })
			}
			BridgeConfigV3::Client { port, host } => {
				Ok(BridgeConfig::Client { port, host })
			}
		})
		.collect()
}

/// Post-quantum JSON manifest (v3).
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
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
}

impl ManifestV3 {
	/// Parse the client's bridge list with the manifest's V3 rules.
	///
	/// # Errors
	/// Rejects unknown fields, duplicate members and repeated server ports.
	pub fn parse_bridges(json: &str) -> serde_json::Result<Vec<BridgeConfig>> {
		#[derive(Deserialize)]
		#[serde(transparent)]
		struct Bridges(
			#[serde(deserialize_with = "bridges_v3")] Vec<BridgeConfig>,
		);

		qos_json::from_slice_unique(json.as_bytes())
			.map(|Bridges(bridges)| bridges)
	}

	/// The SHA-256 of the manifest in QOS canonical JSON.
	#[must_use]
	pub fn manifest_hash(&self) -> Hash256 {
		canonical_json_hash(self)
	}

	pub(crate) fn check_share_set(&self) -> Result<usize, ProtocolError> {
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

	fn key_table<'a>(
		&self,
		entries: &'a [KeyTableEntry],
	) -> Result<KeyTable<'a>, ProtocolError> {
		let quorum_key_id =
			QuorumKeyId::try_from(*self.namespace.quorum_key.node_key_id())
				.map_err(|_| ProtocolError::InvalidKeyTable)?;
		let ids = iter::once(*quorum_key_id.key_id())
			.chain(self.manifest_set.members.iter().map(|m| *m.key_id.key_id()))
			.chain(self.share_set.members.iter().filter_map(
				|m| match &m.key_id {
					AnyKeyId::MlDsa87(id) => Some(*id.key_id()),
					AnyKeyId::P256(_) => None,
				},
			));
		KeyTable::new(entries, ids, &quorum_key_id)
	}
}

fn check_threshold(threshold: u32, members: usize) -> Option<usize> {
	let threshold = usize::try_from(threshold).ok()?;
	(1..=members).contains(&threshold).then_some(threshold)
}

/// A manifest-set member's ML-DSA-87 approval of a [`ManifestV3`].
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalV3 {
	/// The approving member.
	pub member: ManifestSetMemberV3,
	/// The member's `qos/manifest-approval/v1` signature of the manifest hash.
	#[serde(with = "cose_sign1")]
	pub signature: Signature,
}

/// A share-set member's approval of the share it gave a [`ManifestV3`] boot.
#[non_exhaustive]
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all_fields = "camelCase", deny_unknown_fields)]
pub enum ShareApprovalV3 {
	/// A P-256 member's `Approval` sent with a share to `hpkeP256EphP256`.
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
	/// A share posted to a one-time target, as signed and posted.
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
#[derive(PartialEq, Eq, Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestEnvelopeV3 {
	/// Encapsulated manifest.
	pub manifest: ManifestV3,
	/// The manifest's keys, sorted by id; trusted only through its ids.
	pub key_table: Vec<KeyTableEntry>,
	/// Approvals for [`Self::manifest`] from the manifest set.
	pub manifest_set_approvals: Vec<ApprovalV3>,
	/// Share-set approvals the Node records as it takes shares.
	pub share_set_approvals: Vec<ShareApprovalV3>,
}

impl ManifestEnvelopeV3 {
	/// Check the key table and the manifest-set approval threshold.
	///
	/// # Errors
	///
	/// Returns [`ProtocolError`] if the key table, the manifest set or an
	/// approval is invalid, or too few members approved.
	pub fn check_approvals(&self) -> Result<(), ProtocolError> {
		let manifest_set = &self.manifest.manifest_set;
		let mut aliases = HashSet::new();
		let mut ids = HashSet::new();
		for member in &manifest_set.members {
			if !aliases.insert(&member.alias) || !ids.insert(member.key_id) {
				return Err(ProtocolError::DuplicateQuorumMember);
			}
		}
		let threshold =
			check_threshold(manifest_set.threshold, manifest_set.members.len())
				.ok_or(ProtocolError::InvalidManifestSetThreshold)?;

		let table = self.manifest.key_table(&self.key_table)?;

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

		if approvers.len() < threshold {
			return Err(ProtocolError::NotEnoughApprovals);
		}
		Ok(())
	}

	/// Drop approvals that do not verify for this manifest.
	///
	/// # Errors
	///
	/// Returns [`ProtocolError::InvalidKeyTable`] if the key table does not
	/// match the manifest.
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
		.ok_or(KeySetError::KeyId)
		.and_then(|key| VerifyingKey::from_pinned(&approval.member.key_id, key))
		.and_then(|key| {
			key.verify(MANIFEST_APPROVAL, manifest_hash, &approval.signature)
		})
		.map_err(|_| ProtocolError::InvalidManifestApprovalSignature)
}
