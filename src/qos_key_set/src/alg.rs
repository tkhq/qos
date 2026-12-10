//! Algorithm registry.

/// JOSE `alg` of ML-DSA-87 (RFC 9964).
pub const ML_DSA_87: &str = "ML-DSA-87";

/// Private JOSE `alg` of ML-KEM-1024 HPKE: KEM `0x0042`, HKDF-SHA256, AES-256-GCM.
pub const ML_KEM_1024_HPKE: &str = "QOS-HPKE-ML-KEM-1024";

/// The algorithm suite a key id names.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
	/// ML-DSA-87 signing key.
	MlDsa87,
	/// ML-KEM-1024 HPKE encryption key.
	MlKem1024Hpke,
	/// Legacy 130-byte `qos_p256` public key: read and verify only.
	P256Legacy,
}

impl Suite {
	/// The name that prefixes a key id of this suite.
	#[must_use]
	pub const fn text_name(self) -> &'static str {
		match self {
			Self::MlDsa87 => "ml-dsa-87",
			Self::MlKem1024Hpke => "ml-kem-1024",
			Self::P256Legacy => "p256",
		}
	}

	pub(crate) fn from_text_name(name: &str) -> Option<Self> {
		[Self::MlDsa87, Self::MlKem1024Hpke, Self::P256Legacy]
			.into_iter()
			.find(|suite| suite.text_name() == name)
	}
}

/// A suite that has a JWK: every suite but legacy P-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JwkSuite {
	MlDsa87,
	MlKem1024Hpke,
}

impl JwkSuite {
	pub(crate) const fn alg(self) -> &'static str {
		match self {
			Self::MlDsa87 => ML_DSA_87,
			Self::MlKem1024Hpke => ML_KEM_1024_HPKE,
		}
	}

	pub(crate) fn from_alg(alg: &str) -> Option<Self> {
		[Self::MlDsa87, Self::MlKem1024Hpke]
			.into_iter()
			.find(|suite| suite.alg() == alg)
	}

	pub(crate) const fn public_key_len(self) -> usize {
		match self {
			Self::MlDsa87 => 2592,
			Self::MlKem1024Hpke => 1568,
		}
	}
}

impl From<JwkSuite> for Suite {
	fn from(suite: JwkSuite) -> Self {
		match suite {
			JwkSuite::MlDsa87 => Self::MlDsa87,
			JwkSuite::MlKem1024Hpke => Self::MlKem1024Hpke,
		}
	}
}
