//! Legacy `qos_p256` keys, so that old manifests boot and old ciphertexts
//! can be decrypted and re-encrypted. Callers use `qos_p256` types directly;
//! this module adds the P-256 key id and loaders that tie them to the
//! post-quantum keys.

use crate::{
	Error, KeyId, QuorumKeyId, QuorumKeys, TypedKeyId, alg::Suite,
	seed::QuorumSeed,
};
use std::path::Path;

pub use crate::key_id::P256KeyId;

/// Read the quorum key file, as [`QuorumSeed::from_file`] does, into the
/// legacy P-256 key pair and the [`QuorumKeys`] of the same seed. The two
/// keys are unrelated: neither is derivable from the other.
///
/// # Errors
///
/// Returns [`Error::SeedFileRead`] if the file cannot be read,
/// [`Error::SeedFile`] if it is not a quorum key file,
/// [`Error::LegacySeed`] if the seed derives an out-of-range P-256 scalar,
/// which happens for about one seed in 2^31, and [`Error::Crypto`] if
/// deriving the quorum key fails.
pub fn load_quorum_key_file(
	path: impl AsRef<Path>,
) -> Result<(qos_p256::P256Pair, QuorumKeys), Error> {
	let seed = QuorumSeed::from_file(path)?;
	let pair = qos_p256::P256Pair::from_master_seed(seed.as_bytes())
		.map_err(|_| Error::LegacySeed)?;
	Ok((pair, QuorumKeys::from_seed(seed)?))
}

/// The legacy P-256 quorum key from a `p256LegacyKey` key table entry,
/// checked against the manifest's pinned `p256` quorum key id.
///
/// # Errors
///
/// Returns [`Error::WrongSuite`] if `pinned` is not a `p256` id,
/// [`Error::KeyId`] if the SHA-256 of `key` is not `pinned`, and
/// [`Error::PublicKey`] if `key` is not a 130-byte `qos_p256` public key.
pub fn quorum_key_p256(
	pinned: &QuorumKeyId,
	key: &[u8],
) -> Result<qos_p256::P256Public, Error> {
	if pinned.key_id().suite() != Suite::P256Legacy {
		return Err(Error::WrongSuite);
	}
	if KeyId::p256(key) != *pinned.key_id() {
		return Err(Error::KeyId);
	}
	qos_p256::P256Public::from_bytes(key).map_err(|_| Error::PublicKey)
}
