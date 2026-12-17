//! HPKE base mode (RFC 9180) with ML-KEM-1024+P-384,
//! HKDF-SHA384 and AES-256-GCM. One seal per encapsulation.
#![cfg_attr(
	not(test),
	deny(
		clippy::unwrap_used,
		clippy::expect_used,
		clippy::panic,
		clippy::unreachable,
		clippy::todo,
		clippy::unimplemented,
		clippy::indexing_slicing,
		clippy::arithmetic_side_effects
	)
)]

use chacha20::ChaCha20Rng;
use getrandom::SysRng;
use hpke::{
	Deserializable, Kem, OpModeR, OpModeS, Serializable,
	aead::{AeadTag, AesGcm256},
	inout::InOutBuf,
	kdf::HkdfSha384,
	kem::MlKem1024P384,
	rand_core::{CryptoRng, SeedableRng},
};
use std::sync::Arc;
use zeroize::Zeroizing;

type PublicKey = <MlKem1024P384 as Kem>::PublicKey;
type PrivateKey = <MlKem1024P384 as Kem>::PrivateKey;
type EncappedKey = <MlKem1024P384 as Kem>::EncappedKey;

/// HPKE key and operation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
	/// Invalid recipient key.
	#[error("invalid HPKE key")]
	PublicKey,
	/// Generation or sealing failed.
	#[error("HPKE operation failed")]
	Crypto,
	/// Opening failed.
	#[error("HPKE decryption failed")]
	Decryption,
}

const ENC_LEN: usize = 1665;

/// An encapsulation and its authenticated ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedMessage {
	enc: Box<[u8; ENC_LEN]>,
	ciphertext: Vec<u8>,
}

impl SealedMessage {
	/// Load the two transmitted parts. Opening authenticates their contents.
	///
	/// # Errors
	/// Rejects a malformed length or a missing authentication tag.
	pub fn from_parts(enc: &[u8], ciphertext: &[u8]) -> Result<Self, Error> {
		if ciphertext.len() < AeadTag::<AesGcm256>::size() {
			return Err(Error::Decryption);
		}
		Ok(Self {
			enc: Box::new(enc.try_into().map_err(|_| Error::Decryption)?),
			ciphertext: ciphertext.to_vec(),
		})
	}

	/// Borrow the encapsulated key encoding.
	#[must_use]
	pub fn enc(&self) -> &[u8] {
		self.enc.as_slice()
	}

	/// Borrow the ciphertext including its tag.
	#[must_use]
	pub fn ciphertext(&self) -> &[u8] {
		&self.ciphertext
	}
}

/// A validated hybrid recipient public key.
#[derive(Clone)]
pub struct EncapsulationKey {
	key: Arc<PublicKey>,
	bytes: Arc<[u8]>,
}

impl PartialEq for EncapsulationKey {
	fn eq(&self, other: &Self) -> bool {
		self.bytes == other.bytes
	}
}

impl Eq for EncapsulationKey {}

impl std::fmt::Debug for EncapsulationKey {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_tuple("EncapsulationKey")
			.field(&self.sha256_fingerprint())
			.finish()
	}
}

impl EncapsulationKey {
	fn new(key: PublicKey) -> Self {
		Self { bytes: Arc::from(key.to_bytes().as_slice()), key: Arc::new(key) }
	}

	/// Validate both components of a hybrid recipient key.
	///
	/// # Errors
	/// Rejects invalid ML-KEM keys or P-384 points.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
		PublicKey::from_bytes(bytes)
			.map(Self::new)
			.map_err(|_| Error::PublicKey)
	}

	/// Borrow the raw hybrid public key.
	#[must_use]
	pub fn as_bytes(&self) -> &[u8] {
		&self.bytes
	}

	/// Hash the raw public key without any protocol metadata.
	#[must_use]
	pub fn sha256_fingerprint(&self) -> [u8; 32] {
		crate::sha_256(self.as_bytes())
	}
}

/// An ML-KEM-1024+P-384 decapsulation key. It exists only in memory.
pub struct DecapsulationKey(PrivateKey);

impl DecapsulationKey {
	/// Generate a key pair from operating system randomness.
	///
	/// # Errors
	///
	/// Returns an error if key generation fails.
	pub fn generate() -> Result<Self, Error> {
		let mut seed = Zeroizing::new([0u8; 32]);
		getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Crypto)?;
		Self::from_seed(&seed).map_err(|_| Error::Crypto)
	}

	/// Load a key from a secret, uniformly random 32-byte seed.
	///
	/// # Errors
	///
	/// Returns an error if `bytes` is not a valid seed.
	pub fn from_seed(bytes: &[u8; 32]) -> Result<Self, Error> {
		PrivateKey::from_bytes(bytes).map(Self).map_err(|_| Error::PublicKey)
	}

	/// Derive the corresponding recipient key.
	#[must_use]
	pub fn public_key(&self) -> EncapsulationKey {
		EncapsulationKey::new(MlKem1024P384::sk_to_pk(&self.0))
	}

	/// Open a sealed message with the expected context and associated data.
	///
	/// # Errors
	///
	/// Returns the same error for all decryption failures.
	pub fn open(
		&self,
		info: &[u8],
		aad: &[u8],
		sealed: &SealedMessage,
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		let enc = EncappedKey::from_bytes(sealed.enc())
			.map_err(|_| Error::Decryption)?;
		hpke::setup_receiver::<AesGcm256, HkdfSha384, MlKem1024P384>(
			&OpModeR::Base,
			&self.0,
			&enc,
			info,
		)
		.and_then(|mut ctx| ctx.open(sealed.ciphertext(), aad))
		.map(Zeroizing::new)
		.map_err(|_| Error::Decryption)
	}
}

impl std::fmt::Debug for DecapsulationKey {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("DecapsulationKey(..)")
	}
}

impl EncapsulationKey {
	/// Seal one message with a fresh encapsulation.
	///
	/// # Errors
	///
	/// Returns an error if randomness is unavailable or encryption fails.
	pub fn seal(
		&self,
		info: &[u8],
		aad: &[u8],
		plaintext: &[u8],
	) -> Result<SealedMessage, Error> {
		// HPKE requires an infallible CryptoRng. Seed ChaCha20 first so we can
		// return an error if the OS fails to supply randomness.
		let mut rng = ChaCha20Rng::try_from_rng(&mut SysRng)
			.map_err(|_| Error::Crypto)?;
		self.seal_with_rng(info, aad, plaintext, &mut rng)
	}

	fn seal_with_rng(
		&self,
		info: &[u8],
		aad: &[u8],
		plaintext: &[u8],
		rng: &mut impl CryptoRng,
	) -> Result<SealedMessage, Error> {
		let (enc, mut ctx) = hpke::setup_sender_with_rng::<
			AesGcm256,
			HkdfSha384,
			MlKem1024P384,
		>(&OpModeS::Base, &self.key, info, rng)
		.map_err(|_| Error::Crypto)?;
		let mut buf = Zeroizing::new(Vec::new());
		buf.try_reserve_exact(
			plaintext.len().saturating_add(AeadTag::<AesGcm256>::size()),
		)
		.map_err(|_| Error::Crypto)?;
		buf.extend_from_slice(plaintext);
		let tag = ctx
			.seal_inout_detached(InOutBuf::from(buf.as_mut_slice()), aad)
			.map_err(|_| Error::Crypto)?;
		buf.extend_from_slice(&tag.to_bytes());
		Ok(SealedMessage {
			enc: Box::new(enc.to_bytes().into()),
			ciphertext: std::mem::take(&mut *buf),
		})
	}
}

#[cfg(test)]
mod tests;
