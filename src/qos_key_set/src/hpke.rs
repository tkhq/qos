//! HPKE base mode (RFC 9180) with ML-KEM-1024 (KEM `0x0042`), HKDF-SHA256
//! and AES-256-GCM. One seal per encapsulation.

use crate::{
	CoseKey, Error,
	alg::{KeySuite, Suite},
};
use hpke::{
	Deserializable, Kem, OpModeR, OpModeS, Serializable,
	aead::{AeadTag, AesGcm256},
	inout::InOutBuf,
	kdf::HkdfSha256,
	kem::MlKem1024,
	rand_core::{TryCryptoRng, TryRng},
};
use std::convert::Infallible;
use zeroize::{Zeroize, Zeroizing};

type PublicKey = <MlKem1024 as Kem>::PublicKey;
type PrivateKey = <MlKem1024 as Kem>::PrivateKey;
type EncappedKey = <MlKem1024 as Kem>::EncappedKey;

/// Whether `bytes` is an ML-KEM-1024 encapsulation key that passes the
/// FIPS 203 encapsulation key check.
pub(crate) fn is_valid_encapsulation_key(bytes: &[u8]) -> bool {
	PublicKey::from_bytes(bytes).is_ok()
}

/// The operating system random generator. A failed draw zeroes the output
/// and sets `failed`, which the caller must check before using anything
/// drawn.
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
			dst.zeroize();
			self.failed = true;
		}
		Ok(())
	}
}

impl TryCryptoRng for OsRng {}

/// Length of an ML-KEM-1024 encapsulated key.
pub const ENC_LEN: usize = 1568;

/// An ML-KEM-1024 decapsulation key. It exists only in memory.
pub struct DecapsulationKey(PrivateKey);

impl DecapsulationKey {
	/// Generate a key pair from operating system randomness.
	///
	/// # Errors
	///
	/// Returns [`Error::Crypto`] if the operating system random generator
	/// fails.
	pub fn generate() -> Result<Self, Error> {
		let mut seed = Zeroizing::new([0u8; 64]);
		getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Crypto)?;
		PrivateKey::from_bytes(seed.as_slice())
			.map(Self)
			.map_err(|_| Error::Crypto)
	}

	/// Load a key from its 64-byte FIPS 203 seed `d ‖ z`.
	///
	/// # Errors
	///
	/// Returns [`Error::PublicKey`] if `bytes` is not 64 bytes long.
	#[cfg(feature = "test-vectors")]
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
		PrivateKey::from_bytes(bytes).map(Self).map_err(|_| Error::PublicKey)
	}

	/// `ML-KEM-1024.Decaps(self, enc)`: the shared secret, for known-answer tests.
	///
	/// # Errors
	///
	/// Returns [`Error::Decryption`] if `enc` has the wrong length.
	#[cfg(feature = "test-vectors")]
	pub fn decapsulate(&self, enc: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
		let enc =
			EncappedKey::from_bytes(enc).map_err(|_| Error::Decryption)?;
		MlKem1024::decap(&self.0, None, &enc)
			.map(|shared_secret| Zeroizing::new(shared_secret.0.to_vec()))
			.map_err(|_| Error::Decryption)
	}

	/// The encapsulation key.
	#[must_use]
	pub fn public_key(&self) -> CoseKey {
		CoseKey::new(
			KeySuite::MlKem1024Hpke,
			MlKem1024::sk_to_pk(&self.0).to_bytes().to_vec(),
		)
	}

	/// `HPKE.OpenBase(enc, self, info, aad, ciphertext)`.
	///
	/// # Errors
	///
	/// Returns [`Error::Decryption`] for every failure, including ML-KEM's
	/// implicit rejection of a changed `enc`.
	pub fn open(
		&self,
		enc: &[u8],
		info: &[u8],
		aad: &[u8],
		ciphertext: &[u8],
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		let enc =
			EncappedKey::from_bytes(enc).map_err(|_| Error::Decryption)?;
		hpke::setup_receiver::<AesGcm256, HkdfSha256, MlKem1024>(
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
/// Returns [`Error::WrongSuite`] if `key` is not an ML-KEM-1024 HPKE key,
/// [`Error::PublicKey`] if it is not a valid encapsulation key, and
/// [`Error::Crypto`] if the operating system random generator fails or
/// `plaintext` exceeds the AES-256-GCM limit.
pub fn seal(
	key: &CoseKey,
	info: &[u8],
	aad: &[u8],
	plaintext: &[u8],
) -> Result<([u8; ENC_LEN], Vec<u8>), Error> {
	if key.suite() != Suite::MlKem1024Hpke {
		return Err(Error::WrongSuite);
	}
	let key = PublicKey::from_bytes(key.public_key())
		.map_err(|_| Error::PublicKey)?;
	let mut rng = OsRng { failed: false };
	let (enc, mut ctx) = hpke::setup_sender_with_rng::<
		AesGcm256,
		HkdfSha256,
		MlKem1024,
	>(&OpModeS::Base, &key, info, &mut rng)
	.map_err(|_| Error::Crypto)?;
	if rng.failed {
		return Err(Error::Crypto);
	}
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
