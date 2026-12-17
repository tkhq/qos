//! ML-DSA-87 signing (FIPS 204), with an empty context string.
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

use ::ml_dsa::{ExpandedSigningKey, KeyInit, MlDsa87, Verifier};
use getrandom::SysRng;
use std::sync::Arc;

/// Failure to load a key, sign a message or verify a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
	/// Invalid verification key.
	#[error("invalid ML-DSA public key")]
	PublicKey,
	/// Invalid signature encoding or verification failure.
	#[error("invalid ML-DSA signature")]
	Signature,
	/// Randomness or signing failed.
	#[error("ML-DSA signing failed")]
	Crypto,
}

/// Size of an encoded ML-DSA-87 signature.
pub const SIGNATURE_LEN: usize = 4627;

/// An encoded signature. Verification checks its contents against a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature(Box<[u8; SIGNATURE_LEN]>);

impl Signature {
	/// Read a fixed-length signature.
	///
	/// # Errors
	/// Rejects a signature of the wrong size.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
		Ok(Self(bytes.try_into().map(Box::new).map_err(|_| Error::Signature)?))
	}

	/// Borrow the signature encoding.
	#[must_use]
	pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
		&self.0
	}
}

/// An ML-DSA-87 signing key. The expanded key exists only in memory.
pub struct SigningKey(Box<ExpandedSigningKey<MlDsa87>>);

impl SigningKey {
	/// Derive the signing key from a 32-byte seed.
	#[must_use]
	pub fn from_seed(signing_seed: &[u8; 32]) -> Self {
		Self(Box::new(ExpandedSigningKey::from_seed(signing_seed.into())))
	}

	/// Return the public key corresponding to this secret.
	#[must_use]
	pub fn verifying_key(&self) -> VerifyingKey {
		VerifyingKey::new(self.0.verifying_key())
	}

	/// Sign a message with hedged randomness.
	///
	/// # Errors
	///
	/// Returns an error if OS randomness is unavailable or signing fails.
	pub fn sign(&self, msg: &[u8]) -> Result<Signature, Error> {
		let sig = self
			.0
			.sign_randomized(msg, b"", &mut SysRng)
			.map_err(|_| Error::Crypto)?;
		Ok(Signature(Box::new(sig.encode().into())))
	}
}

impl std::fmt::Debug for SigningKey {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("SigningKey(..)")
	}
}

/// A public key with cached verification parameters and its raw encoding.
#[derive(Clone)]
pub struct VerifyingKey {
	key: Arc<::ml_dsa::VerifyingKey<MlDsa87>>,
	bytes: Arc<[u8]>,
}

impl PartialEq for VerifyingKey {
	fn eq(&self, other: &Self) -> bool {
		self.bytes == other.bytes
	}
}

impl Eq for VerifyingKey {}

impl std::fmt::Debug for VerifyingKey {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_tuple("VerifyingKey").field(&self.sha256_fingerprint()).finish()
	}
}

impl VerifyingKey {
	fn new(key: ::ml_dsa::VerifyingKey<MlDsa87>) -> Self {
		Self { bytes: Arc::from(key.encode().as_slice()), key: Arc::new(key) }
	}

	/// Load a raw ML-DSA-87 public key.
	///
	/// # Errors
	/// Rejects an invalid key encoding.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
		::ml_dsa::VerifyingKey::new_from_slice(bytes)
			.map(Self::new)
			.map_err(|_| Error::PublicKey)
	}

	/// Borrow the raw public key.
	#[must_use]
	pub fn as_bytes(&self) -> &[u8] {
		&self.bytes
	}

	/// Hash the raw public key without any protocol metadata.
	#[must_use]
	pub fn sha256_fingerprint(&self) -> [u8; 32] {
		crate::sha_256(self.as_bytes())
	}

	/// Verify a message using an empty context.
	///
	/// # Errors
	/// Rejects malformed signatures and signatures that do not verify.
	pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), Error> {
		let sig =
			::ml_dsa::Signature::<MlDsa87>::try_from(sig.as_bytes().as_slice())
				.map_err(|_| Error::Signature)?;
		self.key.verify(msg, &sig).map_err(|_| Error::Signature)
	}
}
