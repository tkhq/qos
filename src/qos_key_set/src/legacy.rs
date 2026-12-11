//! Legacy `qos_p256` keys, so that old manifests boot, old
//! ciphertexts can be decrypted and re-encrypted, and old signatures verify.
//! These types wrap `qos_p256` and offer no P-256 encryption.

use crate::{
	Error, KeyId, QuorumKeyId, QuorumKeys, TypedKeyId, VerifyingKey,
	alg::Suite, role::SigningRole, seed::QuorumSeed,
};
use std::{fmt, path::Path, str::FromStr};
use zeroize::Zeroizing;

pub use crate::key_id::P256KeyId;

/// A legacy P-256 public key: `qos_p256`'s 130-byte encryption point ‖
/// signing point. It verifies old signatures; nothing encrypts to it.
#[derive(Clone, PartialEq, Eq)]
pub struct P256Public {
	key: qos_p256::P256Public,
	id: P256KeyId,
}

impl P256Public {
	fn new(key: qos_p256::P256Public) -> Self {
		let id = P256KeyId::from_encoding(&key.to_bytes());
		Self { key, id }
	}

	/// Parse the 130-byte encoding.
	///
	/// # Errors
	///
	/// Returns [`Error::PublicKey`] if `bytes` is not two uncompressed SEC1
	/// P-256 points.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
		qos_p256::P256Public::from_bytes(bytes)
			.map(Self::new)
			.map_err(|_| Error::PublicKey)
	}

	/// The 130-byte encoding.
	#[must_use]
	pub fn to_bytes(&self) -> Vec<u8> {
		self.key.to_bytes()
	}

	/// The key id: SHA-256 of the 130-byte encoding.
	#[must_use]
	pub fn id(&self) -> P256KeyId {
		self.id
	}

	/// Verify an old `qos_p256` signature over `msg`.
	///
	/// # Errors
	///
	/// Returns [`Error::Signature`] if the signature was not made by this key
	/// over `msg`.
	pub fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), Error> {
		self.key.verify(msg, signature).map_err(|_| Error::Signature)
	}
}

impl From<qos_p256::P256Public> for P256Public {
	fn from(key: qos_p256::P256Public) -> Self {
		Self::new(key)
	}
}

impl fmt::Debug for P256Public {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_tuple("P256Public").field(&self.id).finish()
	}
}

/// The legacy P-256 quorum key pair, for legacy paths only.
pub struct P256Pair {
	pair: qos_p256::P256Pair,
	public: P256Public,
}

impl P256Pair {
	/// The public key.
	#[must_use]
	pub fn public_key(&self) -> &P256Public {
		&self.public
	}

	/// Sign `msg` as `qos_p256` does.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if `qos_p256` signing fails.
	pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
		self.pair.sign(msg).map_err(|_| Error::Crypto)
	}

	/// Decrypt an old `qos_p256` ciphertext, to re-encrypt its plaintext to a
	/// post-quantum key.
	///
	/// # Errors
	///
	/// Returns [`Error::Decryption`] if the ciphertext does not decrypt under
	/// this key.
	pub fn decrypt(
		&self,
		ciphertext: &[u8],
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		self.pair.decrypt(ciphertext).map_err(|_| Error::Decryption)
	}
}

redacted_debug!(P256Pair);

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
) -> Result<(P256Pair, QuorumKeys), Error> {
	let seed = QuorumSeed::from_file(path)?;
	let pair = qos_p256::P256Pair::from_master_seed(seed.as_bytes())
		.map_err(|_| Error::LegacySeed)?;
	let public = P256Public::new(pair.public_key());
	Ok((P256Pair { pair, public }, QuorumKeys::from_seed(seed)?))
}

/// The id of a key that is either a legacy P-256 key or an ML-DSA-87 key of
/// signing role `R`, as in `namespace.quorum_key` or a v3 share-set member.
pub enum AnyKeyId<R: SigningRole> {
	/// A legacy P-256 key id.
	P256(P256KeyId),
	/// An ML-DSA-87 key id.
	MlDsa87(R::Id),
}

impl<R: SigningRole> Clone for AnyKeyId<R> {
	fn clone(&self) -> Self {
		*self
	}
}

impl<R: SigningRole> Copy for AnyKeyId<R> {}

impl<R: SigningRole> PartialEq for AnyKeyId<R> {
	fn eq(&self, other: &Self) -> bool {
		match (self, other) {
			(Self::P256(a), Self::P256(b)) => a == b,
			(Self::MlDsa87(a), Self::MlDsa87(b)) => a == b,
			_ => false,
		}
	}
}

impl<R: SigningRole> Eq for AnyKeyId<R> {}

impl<R: SigningRole> fmt::Debug for AnyKeyId<R> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "AnyKeyId({self})")
	}
}

impl<R: SigningRole> fmt::Display for AnyKeyId<R> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::P256(id) => id.fmt(f),
			Self::MlDsa87(id) => id.fmt(f),
		}
	}
}

impl<R: SigningRole> FromStr for AnyKeyId<R> {
	type Err = Error;

	fn from_str(text: &str) -> Result<Self, Error> {
		let id: KeyId = text.parse()?;
		P256KeyId::try_from(id)
			.map(Self::P256)
			.or_else(|_| R::Id::try_from(id).map(Self::MlDsa87))
	}
}

/// A public key of signing role `R`: a legacy P-256 key or an ML-DSA-87 key.
pub enum AnyVerifyingKey<R: SigningRole> {
	/// A legacy P-256 key, which verifies old signatures only.
	P256(P256Public),
	/// An ML-DSA-87 key.
	MlDsa87(VerifyingKey<R>),
}

impl<R: SigningRole> AnyVerifyingKey<R> {
	/// The key id.
	#[must_use]
	pub fn id(&self) -> AnyKeyId<R> {
		match self {
			Self::P256(key) => AnyKeyId::P256(key.id()),
			Self::MlDsa87(key) => AnyKeyId::MlDsa87(key.id()),
		}
	}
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
