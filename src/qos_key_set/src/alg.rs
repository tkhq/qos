//! Algorithm registry: each suite is named by its COSE `alg` value.

use crate::ObjectType;
use KeyUse::{
	EphemeralSigning, LegacyP256, OneTimeTargetEncryption, OperatorSigning,
	QuorumSigning,
};

/// The algorithm suite a key id names.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
	/// ML-DSA-87 signing key, COSE `alg` -50.
	MlDsa87,
	/// ML-KEM-1024+P-384 HPKE encryption key: KEM `0x0051`, HKDF-SHA384
	/// and AES-256-GCM, private-use COSE `alg` -65538.
	MlKem1024P384Hpke,
	/// Legacy 130-byte `qos_p256` public key, read and verify only. Its
	/// private-use `alg` -65540 appears only in key ids.
	P256Legacy,
}

/// Uses permitted by the protocol. Each suite opts into its roles explicitly.
#[derive(Clone, Copy)]
pub(crate) enum KeyUse {
	QuorumSigning,
	OperatorSigning,
	EphemeralSigning,
	OneTimeTargetEncryption,
	LegacyP256,
}

impl Suite {
	pub(crate) const fn supports(self, usage: KeyUse) -> bool {
		match self {
			Self::MlDsa87 => {
				matches!(
					usage,
					QuorumSigning | OperatorSigning | EphemeralSigning
				)
			}
			Self::MlKem1024P384Hpke => matches!(usage, OneTimeTargetEncryption),
			Self::P256Legacy => matches!(usage, QuorumSigning | LegacyP256),
		}
	}

	const ALL: [Self; 3] =
		[Self::MlDsa87, Self::MlKem1024P384Hpke, Self::P256Legacy];

	/// The name that prefixes a text key id of this suite.
	#[must_use]
	pub const fn text_name(self) -> &'static str {
		match self {
			Self::MlDsa87 => "ml-dsa-87",
			Self::MlKem1024P384Hpke => "ml-kem-1024-p384",
			Self::P256Legacy => "p256",
		}
	}

	/// The COSE `alg` value.
	#[must_use]
	pub const fn alg(self) -> i64 {
		match self {
			Self::MlDsa87 => -50,
			Self::MlKem1024P384Hpke => -65538,
			Self::P256Legacy => -65540,
		}
	}

	pub(crate) const fn key_id_type(self) -> ObjectType {
		match self {
			Self::MlDsa87 | Self::MlKem1024P384Hpke => {
				ObjectType::ThumbprintKeyId
			}
			Self::P256Legacy => ObjectType::P256LegacyKeyId,
		}
	}

	pub(crate) fn from_alg(alg: i64) -> Option<Self> {
		Self::ALL.into_iter().find(|suite| suite.alg() == alg)
	}

	pub(crate) fn from_text_name(name: &str) -> Option<Self> {
		Self::ALL.into_iter().find(|suite| suite.text_name() == name)
	}
}

/// A suite whose public key is a `COSE_Key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeySuite {
	MlDsa87,
	MlKem1024P384Hpke,
}

impl KeySuite {
	pub(crate) fn from_alg(alg: i64) -> Option<Self> {
		[Self::MlDsa87, Self::MlKem1024P384Hpke]
			.into_iter()
			.find(|suite| Suite::from(*suite).alg() == alg)
	}

	pub(crate) fn is_valid_public_key(self, bytes: &[u8]) -> bool {
		match self {
			Self::MlDsa87 => bytes.len() == 2592,
			Self::MlKem1024P384Hpke => {
				bytes.len() == 1665 && crate::hpke::is_valid_public_key(bytes)
			}
		}
	}
}

impl From<KeySuite> for Suite {
	fn from(suite: KeySuite) -> Self {
		match suite {
			KeySuite::MlDsa87 => Self::MlDsa87,
			KeySuite::MlKem1024P384Hpke => Self::MlKem1024P384Hpke,
		}
	}
}
