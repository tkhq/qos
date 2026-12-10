//! Seed derivation with HKDF-SHA512.

use crate::Error;
use hmac::{
	Hmac, KeyInit, Mac,
	digest::{CtOutput, array::typenum::U32},
};
use sha2::Sha512;
use zeroize::Zeroizing;

const SALT: &[u8] = b"qos_key_set/v1";
const INFO: &[u8] = b"qos_key_set/v1/info";

/// A derivation label. Each kind of seed uses only its own label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
	/// ML-DSA-87 `ξ` of the quorum key, from the quorum seed.
	QuorumMlDsa87,
	/// ML-DSA-87 `ξ` of the ephemeral auth key, from the ephemeral seed.
	EphemeralMlDsa87,
	/// ML-DSA-87 `ξ` of the operator auth key, from the operator seed.
	OperatorMlDsa87,
}

impl Label {
	/// Every label.
	pub const ALL: [Self; 3] =
		[Self::QuorumMlDsa87, Self::EphemeralMlDsa87, Self::OperatorMlDsa87];

	/// The label bytes.
	#[must_use]
	pub const fn as_bytes(self) -> &'static [u8] {
		match self {
			Self::QuorumMlDsa87 => b"qos_key_set/v1/quorum/ml-dsa-87",
			Self::EphemeralMlDsa87 => b"qos_key_set/v1/ephemeral/ml-dsa-87",
			Self::OperatorMlDsa87 => b"qos_key_set/v1/operator/ml-dsa-87",
		}
	}
}

/// Derive 32 bytes from a seed:
/// `HKDF-Expand-SHA512(HKDF-Extract-SHA512(SALT, seed), INFO ‖ u32_be(len(label)) ‖ label, 32)`.
///
/// # Errors
///
/// Returns [`Error::Crypto`] if HKDF fails.
pub fn derive(
	seed: &[u8; 32],
	label: Label,
) -> Result<Zeroizing<[u8; 32]>, Error> {
	let label = label.as_bytes();
	let label_len =
		u32::try_from(label.len()).map_err(|_| Error::Crypto)?.to_be_bytes();
	let prk = hmac(SALT, &[seed])?;
	let okm = hmac(prk.as_bytes(), &[INFO, &label_len, label, &[1]])?;
	let (out, _) = okm.as_bytes().split_ref::<U32>();
	Ok(Zeroizing::new(out.0))
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Result<CtOutput<Hmac<Sha512>>, Error> {
	let mut mac =
		Hmac::<Sha512>::new_from_slice(key).map_err(|_| Error::Crypto)?;
	for part in parts {
		mac.update(part);
	}
	Ok(mac.finalize())
}
