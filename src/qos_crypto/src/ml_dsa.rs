//! ML-DSA-87 signing (FIPS 204), with an empty context string.

use ::ml_dsa::{ExpandedSigningKey, KeyInit, MlDsa87, Verifier};
use getrandom::SysRng;
use std::{
	fmt::{self, Debug, Formatter},
	sync::Arc,
};

/// ML-DSA errors.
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

const SIGNATURE_LEN: usize = 4627;
const VERIFYING_KEY_LEN: usize = 2592;

/// A decoded ML-DSA-87 signature.
#[derive(Debug, Clone, PartialEq)]
pub struct Signature(Box<::ml_dsa::Signature<MlDsa87>>);

impl Eq for Signature {}

impl Signature {
	/// Decode a signature.
	///
	/// # Errors
	///
	/// Rejects a malformed signature encoding.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
		::ml_dsa::Signature::try_from(bytes)
			.map(|sig| Self(Box::new(sig)))
			.map_err(|_| Error::Signature)
	}

	/// The signature encoding.
	#[must_use]
	pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
		self.0.encode().into()
	}
}

/// An ML-DSA-87 signing key.
pub struct SigningKey(Box<ExpandedSigningKey<MlDsa87>>);

impl SigningKey {
	/// Derive the signing key from a 32-byte seed.
	#[must_use]
	pub fn from_seed(signing_seed: &[u8; 32]) -> Self {
		Self(Box::new(ExpandedSigningKey::from_seed(signing_seed.into())))
	}

	/// The verification key.
	#[must_use]
	pub fn verifying_key(&self) -> VerifyingKey {
		VerifyingKey(Arc::new(self.0.verifying_key()))
	}

	/// Sign a message with hedged randomness.
	///
	/// # Errors
	///
	/// Returns an error if OS randomness is unavailable or signing fails.
	pub fn sign(&self, msg: &[u8]) -> Result<Signature, Error> {
		self.0
			.sign_randomized(msg, b"", &mut SysRng)
			.map(|sig| Signature(Box::new(sig)))
			.map_err(|_| Error::Crypto)
	}
}

impl Debug for SigningKey {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.write_str("SigningKey(..)")
	}
}

/// A validated ML-DSA-87 verification key.
#[derive(Clone)]
pub struct VerifyingKey(Arc<::ml_dsa::VerifyingKey<MlDsa87>>);

impl PartialEq for VerifyingKey {
	fn eq(&self, other: &Self) -> bool {
		self.0 == other.0
	}
}

impl Eq for VerifyingKey {}

impl Debug for VerifyingKey {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.debug_tuple("VerifyingKey")
			.field(&crate::sha_256(&self.to_bytes()))
			.finish()
	}
}

impl VerifyingKey {
	/// Load a raw ML-DSA-87 public key.
	///
	/// # Errors
	///
	/// Rejects an invalid key encoding.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
		::ml_dsa::VerifyingKey::new_from_slice(bytes)
			.map(|key| Self(Arc::new(key)))
			.map_err(|_| Error::PublicKey)
	}

	/// The raw public key.
	#[must_use]
	pub fn to_bytes(&self) -> [u8; VERIFYING_KEY_LEN] {
		self.0.encode().into()
	}

	/// Verify a signature on `msg`.
	///
	/// # Errors
	///
	/// Rejects signatures that do not verify.
	pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), Error> {
		self.0.verify(msg, &sig.0).map_err(|_| Error::Signature)
	}
}

#[cfg(test)]
mod tests {
	use super::{Signature, SigningKey, VerifyingKey};
	use crate::test_vectors::{hex, kat};

	#[test]
	fn signing_key_debug_redacts_the_secret() {
		assert_eq!(
			format!("{:?}", SigningKey::from_seed(&[7; 32])),
			"SigningKey(..)"
		);
	}

	#[test]
	fn ml_dsa_87_keygen_from_seed_matches_acvp_public_keys() {
		for test in kat("ml_dsa_87_keygen") {
			let key =
				SigningKey::from_seed(&hex(&test["seed"]).try_into().unwrap());
			assert_eq!(
				key.verifying_key().to_bytes().as_slice(),
				hex(&test["pk"]),
				"tcId {}",
				test["tcId"]
			);
		}
	}

	#[test]
	fn ml_dsa_87_verify_accepts_exactly_the_valid_wycheproof_signatures() {
		for test in kat("ml_dsa_87_verify") {
			let result =
				VerifyingKey::from_bytes(&hex(&test["pk"])).and_then(|key| {
					let sig = Signature::from_bytes(&hex(&test["sig"]))?;
					key.verify(&hex(&test["msg"]), &sig)
				});
			assert_eq!(
				result.is_ok(),
				test["valid"].as_bool().unwrap(),
				"tcId {} {}",
				test["tcId"],
				test["comment"]
			);
		}
	}
}
