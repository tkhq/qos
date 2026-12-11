//! Seed derivation with HKDF-SHA512.

use hmac::{
	Hmac, KeyInit, Mac,
	digest::{CtOutput, Key, array::typenum::U32},
};
use sha2::Sha512;
use zeroize::Zeroizing;

const SALT: &[u8] = b"qos_key_set/v1";
const INFO: &[u8] = b"qos_key_set/v1/info";

/// A derivation label. Each kind of seed uses only its own label.
#[derive(Debug, Clone, Copy)]
pub enum Label {
	/// ML-DSA-87 `ξ` of the quorum key, from the quorum seed.
	QuorumMlDsa87,
	/// ML-DSA-87 `ξ` of the ephemeral auth key, from the ephemeral seed.
	EphemeralMlDsa87,
	/// ML-DSA-87 `ξ` of the operator auth key, from the operator seed.
	#[cfg(any(feature = "client", feature = "test-vectors"))]
	OperatorMlDsa87,
}

impl Label {
	/// Every label.
	#[cfg(feature = "test-vectors")]
	pub const ALL: [Self; 3] =
		[Self::QuorumMlDsa87, Self::EphemeralMlDsa87, Self::OperatorMlDsa87];

	/// The label bytes.
	#[must_use]
	pub const fn as_bytes(self) -> &'static [u8] {
		match self {
			Self::QuorumMlDsa87 => b"qos_key_set/v1/quorum/ml-dsa-87",
			Self::EphemeralMlDsa87 => b"qos_key_set/v1/ephemeral/ml-dsa-87",
			#[cfg(any(feature = "client", feature = "test-vectors"))]
			Self::OperatorMlDsa87 => b"qos_key_set/v1/operator/ml-dsa-87",
		}
	}
}

/// Derive 32 bytes from a seed:
/// `HKDF-Expand-SHA512(HKDF-Extract-SHA512(SALT, seed), INFO ‖ u32_be(len(label)) ‖ label, 32)`.
#[must_use]
pub fn derive(seed: &[u8; 32], label: Label) -> Zeroizing<[u8; 32]> {
	let label = label.as_bytes();
	let [.., a, b, c, d] = label.len().to_be_bytes();
	let prk = hmac(SALT, &[seed]);
	let okm = hmac(prk.as_bytes(), &[INFO, &[a, b, c, d], label, &[1]]);
	let (out, _) = okm.as_bytes().split_ref::<U32>();
	Zeroizing::new(out.0)
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> CtOutput<Hmac<Sha512>> {
	// Every key (SALT and the 64-byte PRK) is shorter than the 128-byte
	// SHA-512 block, and HMAC pads a short key with zeros to the block size.
	let mut block = Zeroizing::new(Key::<Hmac<Sha512>>::default());
	for (b, k) in block.iter_mut().zip(key) {
		*b = *k;
	}
	let mut mac = Hmac::<Sha512>::new(&block);
	for part in parts {
		mac.update(part);
	}
	mac.finalize()
}
