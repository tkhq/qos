//! Seed derivation with HKDF-SHA512.

use crate::Error;
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

const SALT: &[u8] = b"qos_key_set/v1";
const INFO: &[u8] = b"qos_key_set/v1/info";

/// A derivation label. Each kind of seed uses only its own label.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Label {
	/// ML-DSA-87 `ξ` of the quorum key, from the quorum seed.
	QuorumMlDsa87,
	/// ML-DSA-87 `ξ` of the ephemeral auth key, from the ephemeral seed.
	EphemeralMlDsa87,
	/// ML-DSA-87 `ξ` of the operator auth key, from the operator seed.
	#[cfg(feature = "client")]
	OperatorMlDsa87,
}

impl Label {
	#[must_use]
	pub(crate) const fn as_bytes(self) -> &'static [u8] {
		match self {
			Self::QuorumMlDsa87 => b"qos_key_set/v1/quorum/ml-dsa-87",
			Self::EphemeralMlDsa87 => b"qos_key_set/v1/ephemeral/ml-dsa-87",
			#[cfg(feature = "client")]
			Self::OperatorMlDsa87 => b"qos_key_set/v1/operator/ml-dsa-87",
		}
	}
}

/// Derive the signing seed for this role with HKDF-SHA512.
pub(crate) fn derive(
	seed: &[u8; 32],
	label: Label,
) -> Result<Zeroizing<[u8; 32]>, Error> {
	let label = label.as_bytes();
	let len = u32::try_from(label.len()).map_err(|_| Error::Crypto)?;
	let mut signing_seed = Zeroizing::new([0u8; 32]);
	Hkdf::<Sha512>::new(Some(SALT), seed)
		.expand_multi_info(
			&[INFO, &len.to_be_bytes(), label],
			signing_seed.as_mut_slice(),
		)
		.map_err(|_| Error::Crypto)?;
	Ok(signing_seed)
}
