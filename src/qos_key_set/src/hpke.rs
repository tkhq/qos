//! HPKE base mode (RFC 9180) with ML-KEM-1024+P-384,
//! HKDF-SHA384 and AES-256-GCM. One seal per encapsulation.

use crate::{CoseKey, Error, alg::CoseKeySuite};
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
use zeroize::Zeroizing;

type PublicKey = <MlKem1024P384 as Kem>::PublicKey;
type PrivateKey = <MlKem1024P384 as Kem>::PrivateKey;
type EncappedKey = <MlKem1024P384 as Kem>::EncappedKey;

/// Validate both the ML-KEM encapsulation key and the P-384 point.
pub(crate) fn is_valid_public_key(bytes: &[u8]) -> bool {
	PublicKey::from_bytes(bytes).is_ok()
}

pub(crate) const ENC_LEN: usize = 1665;

/// An ML-KEM-1024+P-384 decapsulation key. It exists only in memory.
pub(crate) struct DecapsulationKey(PrivateKey);

impl DecapsulationKey {
	/// Generate a key pair from operating system randomness.
	///
	/// # Errors
	///
	/// Returns an error if key generation fails.
	pub(crate) fn generate() -> Result<Self, Error> {
		let mut seed = Zeroizing::new([0u8; 32]);
		getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Crypto)?;
		PrivateKey::from_bytes(seed.as_slice())
			.map(Self)
			.map_err(|_| Error::Crypto)
	}

	/// Load a key from its 32-byte seed.
	///
	/// # Errors
	///
	/// Returns an error if `bytes` is not a valid seed.
	#[cfg(test)]
	pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
		PrivateKey::from_bytes(bytes).map(Self).map_err(|_| Error::PublicKey)
	}

	#[must_use]
	pub(crate) fn public_key(&self) -> CoseKey {
		CoseKey::new(
			CoseKeySuite::MlKem1024P384Hpke,
			MlKem1024P384::sk_to_pk(&self.0).to_bytes().to_vec(),
		)
	}

	/// `HPKE.OpenBase(enc, self, info, aad, ciphertext)`.
	///
	/// # Errors
	///
	/// Returns the same error for all decryption failures.
	pub(crate) fn open(
		&self,
		enc: &[u8],
		info: &[u8],
		aad: &[u8],
		ciphertext: &[u8],
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		let enc =
			EncappedKey::from_bytes(enc).map_err(|_| Error::Decryption)?;
		hpke::setup_receiver::<AesGcm256, HkdfSha384, MlKem1024P384>(
			&OpModeR::Base,
			&self.0,
			&enc,
			info,
		)
		.and_then(|mut ctx| ctx.open(ciphertext, aad))
		.map(Zeroizing::new)
		.map_err(|_| Error::Decryption)
	}
}

redacted_debug!(DecapsulationKey);

/// `HPKE.SealBase(key, info, aad, plaintext)`; returns `(enc, ciphertext)`.
///
/// # Errors
///
/// Returns an error if the public key is invalid or encryption fails.
pub(crate) fn seal(
	key: &CoseKey,
	info: &[u8],
	aad: &[u8],
	plaintext: &[u8],
) -> Result<([u8; ENC_LEN], Vec<u8>), Error> {
	// HPKE requires an infallible CryptoRng. Seed ChaCha20 first so we can
	// return an error if the OS fails to supply randomness.
	let mut rng =
		ChaCha20Rng::try_from_rng(&mut SysRng).map_err(|_| Error::Crypto)?;
	seal_with_rng(key.public_key(), info, aad, plaintext, &mut rng)
}

pub(crate) fn seal_with_rng(
	key: &[u8],
	info: &[u8],
	aad: &[u8],
	plaintext: &[u8],
	rng: &mut impl CryptoRng,
) -> Result<([u8; ENC_LEN], Vec<u8>), Error> {
	let key = PublicKey::from_bytes(key).map_err(|_| Error::PublicKey)?;
	let (enc, mut ctx) = hpke::setup_sender_with_rng::<
		AesGcm256,
		HkdfSha384,
		MlKem1024P384,
	>(&OpModeS::Base, &key, info, rng)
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
	Ok((enc.to_bytes().into(), std::mem::take(&mut *buf)))
}
