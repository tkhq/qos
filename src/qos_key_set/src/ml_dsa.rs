//! ML-DSA-87 signing (FIPS 204), with an empty context string.

use crate::{CoseKey, Error, alg::CoseKeySuite};
use ::ml_dsa::{
	ExpandedSigningKey, KeyInit, MlDsa87, Signature, Verifier, VerifyingKey,
};
use getrandom::SysRng;

pub(crate) const SIGNATURE_LEN: usize = 4627;

/// An ML-DSA-87 signing key. The expanded key exists only in memory.
pub(crate) struct SigningKey(Box<ExpandedSigningKey<MlDsa87>>);

impl SigningKey {
	/// Derive the signing key from a 32-byte seed.
	pub(crate) fn from_seed(signing_seed: &[u8; 32]) -> Self {
		Self(Box::new(ExpandedSigningKey::from_seed(signing_seed.into())))
	}

	#[must_use]
	pub(crate) fn public_key(&self) -> CoseKey {
		CoseKey::new(
			CoseKeySuite::MlDsa87,
			self.0.verifying_key().encode().to_vec(),
		)
	}

	/// Sign a message with hedged randomness.
	///
	/// # Errors
	///
	/// Returns an error if OS randomness is unavailable or signing fails.
	pub(crate) fn sign(
		&self,
		msg: &[u8],
	) -> Result<Box<[u8; SIGNATURE_LEN]>, Error> {
		let sig = self
			.0
			.sign_randomized(msg, b"", &mut SysRng)
			.map_err(|_| Error::Crypto)?;
		Ok(Box::new(sig.encode().into()))
	}
}

redacted_debug!(SigningKey);

pub(crate) fn verify(
	key: &CoseKey,
	msg: &[u8],
	sig: &[u8],
) -> Result<(), Error> {
	let key = VerifyingKey::<MlDsa87>::new_from_slice(key.public_key())
		.map_err(|_| Error::Signature)?;
	let sig =
		Signature::<MlDsa87>::try_from(sig).map_err(|_| Error::Signature)?;
	key.verify(msg, &sig).map_err(|_| Error::Signature)
}
