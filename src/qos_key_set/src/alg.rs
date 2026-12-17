//! Algorithm suites supported by `qos_key_set`.

use crate::ObjectType;
use KeyUse::{
	EphemeralSigning, LegacyP256, OneTimeTargetEncryption, OperatorSigning,
	QuorumSigning,
};

/// Algorithms recognized in QOS key IDs.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
	/// ML-DSA-87 signing key.
	MlDsa87,
	/// Hybrid ML-KEM-1024+P-384 HPKE encryption key.
	MlKem1024P384Hpke,
	/// Legacy `qos_p256` public key used for key IDs and pinning.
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
