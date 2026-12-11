//! Algorithm registry: each suite is named by its COSE `alg` value.

use crate::ObjectType;

/// The algorithm suite a key id names.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
	/// ML-DSA-87 signing key, COSE `alg` -50.
	MlDsa87,
	/// ML-KEM-1024 HPKE encryption key: KEM `0x0042`, HKDF-SHA256 and
	/// AES-256-GCM, private-use COSE `alg` -65537.
	MlKem1024Hpke,
	/// Legacy 130-byte `qos_p256` public key, read and verify only. Its
	/// private-use `alg` -65540 appears only in key ids.
	P256Legacy,
}

impl Suite {
	const ALL: [Self; 3] =
		[Self::MlDsa87, Self::MlKem1024Hpke, Self::P256Legacy];

	/// The name that prefixes a text key id of this suite.
	#[must_use]
	pub const fn text_name(self) -> &'static str {
		match self {
			Self::MlDsa87 => "ml-dsa-87",
			Self::MlKem1024Hpke => "ml-kem-1024",
			Self::P256Legacy => "p256",
		}
	}

	/// The COSE `alg` value.
	#[must_use]
	pub const fn alg(self) -> i64 {
		match self {
			Self::MlDsa87 => -50,
			Self::MlKem1024Hpke => -65537,
			Self::P256Legacy => -65540,
		}
	}

	pub(crate) const fn key_id_type(self) -> ObjectType {
		match self {
			Self::MlDsa87 | Self::MlKem1024Hpke => ObjectType::ThumbprintKeyId,
			Self::P256Legacy => ObjectType::P256LegacyKeyId,
		}
	}

	const fn json_node_type(self) -> &'static str {
		match self {
			Self::MlDsa87 => "mlDsa87KeyId",
			Self::MlKem1024Hpke => "mlKem1024KeyId",
			Self::P256Legacy => "p256KeyId",
		}
	}

	pub(crate) fn from_alg(alg: i64) -> Option<Self> {
		Self::ALL.into_iter().find(|suite| suite.alg() == alg)
	}

	pub(crate) fn from_text_name(name: &str) -> Option<Self> {
		Self::ALL.into_iter().find(|suite| suite.text_name() == name)
	}

	pub(crate) fn from_json_node_type(name: &str) -> Option<Self> {
		Self::ALL.into_iter().find(|suite| suite.json_node_type() == name)
	}
}

/// A suite whose public key is a `COSE_Key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeySuite {
	MlDsa87,
	MlKem1024Hpke,
}

impl KeySuite {
	pub(crate) fn from_alg(alg: i64) -> Option<Self> {
		[Self::MlDsa87, Self::MlKem1024Hpke]
			.into_iter()
			.find(|suite| Suite::from(*suite).alg() == alg)
	}

	pub(crate) const fn public_key_len(self) -> usize {
		match self {
			Self::MlDsa87 => 2592,
			Self::MlKem1024Hpke => 1568,
		}
	}
}

impl From<KeySuite> for Suite {
	fn from(suite: KeySuite) -> Self {
		match suite {
			KeySuite::MlDsa87 => Self::MlDsa87,
			KeySuite::MlKem1024Hpke => Self::MlKem1024Hpke,
		}
	}
}
