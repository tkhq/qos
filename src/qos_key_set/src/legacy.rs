//! Identify legacy P-256 keys and load a public key against a pinned quorum id.

use crate::{Error, QuorumKeyId, TypedKeyId, alg::KeyUse};
use qos_p256::P256Public;

pub use crate::key_id::P256KeyId;

/// Parse a legacy P-256 public key and check it against the pinned quorum key ID.
///
/// # Errors
///
/// Returns an error if `pinned` is not a legacy P-256 ID, the key is invalid,
/// or its ID does not match `pinned`.
pub fn quorum_key_p256(
	pinned: &QuorumKeyId,
	key: &[u8],
) -> Result<P256Public, Error> {
	if !pinned.key_id().suite().supports(KeyUse::LegacyP256) {
		return Err(Error::WrongSuite);
	}
	let key = P256Public::from_bytes(key).map_err(|_| Error::PublicKey)?;
	if P256KeyId::from_public_key(&key).key_id() != pinned.key_id() {
		return Err(Error::KeyId);
	}
	Ok(key)
}
