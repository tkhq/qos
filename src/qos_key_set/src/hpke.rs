//! HPKE base mode (RFC 9180) with ML-KEM-1024+P-384 (KEM `0x0051`),
//! HKDF-SHA384 and AES-256-GCM. One seal per encapsulation.

use crate::{CoseKey, Error, alg::KeySuite};
use hpke::{
	Deserializable, Kem, OpModeR, OpModeS, Serializable,
	aead::{AeadTag, AesGcm256},
	inout::InOutBuf,
	kdf::HkdfSha384,
	kem::MlKem1024P384,
	rand_core::{CryptoRng, TryCryptoRng, TryRng},
};
use std::convert::Infallible;
use zeroize::Zeroizing;

type PublicKey = <MlKem1024P384 as Kem>::PublicKey;
type PrivateKey = <MlKem1024P384 as Kem>::PrivateKey;
type EncappedKey = <MlKem1024P384 as Kem>::EncappedKey;

/// Whether `bytes` is an ML-KEM-1024+P-384 public key: an ML-KEM-1024
/// encapsulation key that passes the FIPS 203 check, then an uncompressed
/// P-384 point on the curve.
pub(crate) fn is_valid_public_key(bytes: &[u8]) -> bool {
	PublicKey::from_bytes(bytes).is_ok()
}

/// The operating system random generator. A failed draw fills the output
/// with 0x01 bytes, a nonzero P-384 scalar that ends the scalar rejection loop,
/// and sets `failed`, which the caller must check before using anything drawn.
struct OsRng {
	failed: bool,
}

impl TryRng for OsRng {
	type Error = Infallible;

	fn try_next_u32(&mut self) -> Result<u32, Infallible> {
		let mut bytes = [0u8; 4];
		self.try_fill_bytes(&mut bytes)?;
		Ok(u32::from_le_bytes(bytes))
	}

	fn try_next_u64(&mut self) -> Result<u64, Infallible> {
		let mut bytes = [0u8; 8];
		self.try_fill_bytes(&mut bytes)?;
		Ok(u64::from_le_bytes(bytes))
	}

	fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
		if getrandom::fill(dst).is_err() {
			dst.fill(1);
			self.failed = true;
		}
		Ok(())
	}
}

impl TryCryptoRng for OsRng {}

pub(crate) const ENC_LEN: usize = 1665;

/// An ML-KEM-1024+P-384 decapsulation key. It exists only in memory.
pub(crate) struct DecapsulationKey(PrivateKey);

impl DecapsulationKey {
	/// Generate a key pair from operating system randomness.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if the operating system random generator
	/// fails.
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
	/// Returns [`Error::PublicKey`] if `bytes` is not 32 bytes long.
	#[cfg(test)]
	pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
		PrivateKey::from_bytes(bytes).map(Self).map_err(|_| Error::PublicKey)
	}

	/// `Decaps(self, enc)`: the shared secret, for known-answer tests.
	///
	/// # Errors
	///
	/// Returns [`Error::Decryption`] if `enc` has the wrong length or its
	/// P-384 point is not on the curve.
	#[cfg(test)]
	pub(crate) fn decapsulate(
		&self,
		enc: &[u8],
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		let enc =
			EncappedKey::from_bytes(enc).map_err(|_| Error::Decryption)?;
		MlKem1024P384::decap(&self.0, None, &enc)
			.map(|shared_secret| Zeroizing::new(shared_secret.0.to_vec()))
			.map_err(|_| Error::Decryption)
	}

	#[must_use]
	pub(crate) fn public_key(&self) -> CoseKey {
		CoseKey::new(
			KeySuite::MlKem1024P384Hpke,
			MlKem1024P384::sk_to_pk(&self.0).to_bytes().to_vec(),
		)
	}

	/// `HPKE.OpenBase(enc, self, info, aad, ciphertext)`.
	///
	/// # Errors
	///
	/// Returns [`Error::Decryption`] for every failure, including ML-KEM's
	/// implicit rejection of a changed `enc` and a P-384 point that is not
	/// on the curve.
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
/// Returns [`Error::PublicKey`] if `key` is not a valid public key, and
/// [`Error::Crypto`] if the operating system random generator fails or
/// `plaintext` exceeds the AES-256-GCM limit.
pub(crate) fn seal(
	key: &CoseKey,
	info: &[u8],
	aad: &[u8],
	plaintext: &[u8],
) -> Result<([u8; ENC_LEN], Vec<u8>), Error> {
	let mut rng = OsRng { failed: false };
	let sealed =
		seal_with_rng(key.public_key(), info, aad, plaintext, &mut rng)?;
	if rng.failed {
		return Err(Error::Crypto);
	}
	Ok(sealed)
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
