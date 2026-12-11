//! ML-DSA-87 signing (FIPS 204), with an empty context string.

use crate::{
	CoseKey, Error,
	alg::{KeySuite, Suite},
};
use aws_lc_rs::signature::{
	KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

/// Length of an ML-DSA-87 signature.
pub const SIGNATURE_LEN: usize = 4627;

/// An ML-DSA-87 signing key. The expanded key exists only in memory.
pub struct SigningKey(PqdsaKeyPair);

impl SigningKey {
	/// Run `ML-DSA-87.KeyGen_internal(xi)`.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if key generation fails.
	pub fn from_xi(xi: &[u8; 32]) -> Result<Self, Error> {
		PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, xi)
			.map(Self)
			.map_err(|_| Error::Crypto)
	}

	/// The public key.
	#[must_use]
	pub fn public_key(&self) -> CoseKey {
		CoseKey::new(KeySuite::MlDsa87, self.0.public_key().as_ref().to_vec())
	}

	/// Sign a message with hedged randomness.
	///
	/// If the operating system random generator fails, AWS-LC aborts the
	/// process instead of returning.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if AWS-LC reports a signing failure.
	pub fn sign(&self, msg: &[u8]) -> Result<Box<[u8; SIGNATURE_LEN]>, Error> {
		let mut sig = Box::new([0u8; SIGNATURE_LEN]);
		self.0.sign(msg, &mut sig[..]).map_err(|_| Error::Crypto)?;
		Ok(sig)
	}
}

redacted_debug!(SigningKey);

/// Verify an ML-DSA-87 signature.
///
/// # Errors
///
/// Returns [`Error::WrongSuite`] if `key` is not an ML-DSA-87 key and
/// [`Error::Signature`] if the signature does not verify.
pub fn verify(key: &CoseKey, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
	if key.suite() != Suite::MlDsa87 {
		return Err(Error::WrongSuite);
	}
	UnparsedPublicKey::new(&ML_DSA_87, key.public_key())
		.verify(msg, sig)
		.map_err(|_| Error::Signature)
}
