//! Identify legacy P-256 keys and load a public key against a pinned quorum id.

use crate::{Error, KeyId, QuorumKeyId, TypedKeyId, alg::KeyUse};

pub use crate::key_id::P256KeyId;

/// Parse a legacy P-256 public key and check it against the pinned quorum key id.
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
	if !pinned.key_id().suite().supports(KeyUse::LegacyP256) {
		return Err(Error::WrongSuite);
	}
	if KeyId::p256(key) != *pinned.key_id() {
		return Err(Error::KeyId);
	}
	qos_p256::P256Public::from_bytes(key).map_err(|_| Error::PublicKey)
}
