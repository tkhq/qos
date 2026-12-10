//! HPKE base mode (RFC 9180) with ML-KEM-1024 (KEM `0x0042`), HKDF-SHA256
//! and AES-256-GCM. One seal per encapsulation.

use crate::{
	Error, Jwk,
	alg::{JwkSuite, Suite},
};
use hpke::{
	Deserializable, HpkeError, Kem, OpModeR, OpModeS, Serializable,
	aead::{AeadTag, AesGcm256},
	hybrid_array::{Array, typenum::U32},
	inout::InOutBuf,
	kdf::HkdfSha256,
	kem::SharedSecret,
	rand_core::{CryptoRng, TryCryptoRng, TryRng},
};
use ml_kem::{
	Ciphertext, KeyExport, KeySizeUser, MlKem1024, Seed,
	kem::{Decapsulate, Encapsulate},
};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use std::convert::Infallible;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

/// HPKE KEM `0x0042` over the `ml-kem` crate. Its private key also loads
/// the expanded FIPS 203 form, which `hpke::kem::MlKem1024` cannot.
struct MlKem;

#[derive(Clone, Debug, PartialEq, Eq)]
struct PublicKey(ml_kem::EncapsulationKey<MlKem1024>);

#[derive(Clone)]
struct PrivateKey(ml_kem::DecapsulationKey<MlKem1024>);

#[derive(Clone)]
struct EncappedKey(Ciphertext<MlKem1024>);

fn write(buf: &mut [u8], bytes: &[u8]) {
	for (out, byte) in buf.iter_mut().zip(bytes) {
		*out = *byte;
	}
}

impl Serializable for PublicKey {
	type OutputSize =
		<ml_kem::EncapsulationKey<MlKem1024> as KeySizeUser>::KeySize;

	fn write_exact(&self, buf: &mut [u8]) {
		write(buf, &self.0.to_bytes());
	}
}

impl Deserializable for PublicKey {
	fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
		let bytes = <&Array<u8, Self::OutputSize>>::try_from(encoded)
			.map_err(|_| HpkeError::ValidationError)?;
		ml_kem::EncapsulationKey::new(bytes)
			.map(Self)
			.map_err(|_| HpkeError::ValidationError)
	}
}

/// Whether `bytes` is an ML-KEM-1024 encapsulation key that passes the
/// FIPS 203 encapsulation key check.
pub(crate) fn is_valid_encapsulation_key(bytes: &[u8]) -> bool {
	PublicKey::from_bytes(bytes).is_ok()
}

#[expect(deprecated, reason = "known-answer vectors give expanded keys")]
impl Serializable for PrivateKey {
	type OutputSize = <ml_kem::DecapsulationKey<MlKem1024> as ml_kem::ExpandedKeyEncoding>::EncodedSize;

	fn write_exact(&self, buf: &mut [u8]) {
		use ml_kem::ExpandedKeyEncoding;
		let mut bytes = self.0.to_expanded_bytes();
		write(buf, &bytes);
		bytes.as_mut_slice().zeroize();
	}
}

impl Deserializable for PrivateKey {
	#[expect(deprecated, reason = "known-answer vectors give expanded keys")]
	fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
		let bytes = <&Array<u8, Self::OutputSize>>::try_from(encoded)
			.map_err(|_| HpkeError::ValidationError)?;
		ml_kem::DecapsulationKey::from_expanded(bytes)
			.map(Self)
			.map_err(|_| HpkeError::ValidationError)
	}
}

impl ConstantTimeEq for PrivateKey {
	fn ct_eq(&self, other: &Self) -> Choice {
		Choice::from(u8::from(self.0 == other.0))
	}
}

impl Serializable for EncappedKey {
	type OutputSize = <MlKem1024 as ml_kem::kem::Kem>::CiphertextSize;

	fn write_exact(&self, buf: &mut [u8]) {
		write(buf, &self.0);
	}
}

impl Deserializable for EncappedKey {
	fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
		Ciphertext::<MlKem1024>::try_from(encoded)
			.map(Self)
			.map_err(|_| HpkeError::ValidationError)
	}
}

impl Kem for MlKem {
	type PublicKey = PublicKey;
	type PrivateKey = PrivateKey;
	type EncappedKey = EncappedKey;
	type NSecret = U32;

	const KEM_ID: u16 = 0x0042;

	fn sk_to_pk(sk: &PrivateKey) -> PublicKey {
		PublicKey(sk.0.encapsulation_key().clone())
	}

	/// `LabeledDerive(ikm, "DeriveKeyPair", "", 64)` over SHAKE256, as
	/// `hpke::kem::MlKem1024` derives, then ML-KEM-1024 key generation from
	/// the 64-byte seed.
	fn derive_keypair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
		let mut xof = Shake256::default();
		for part in [
			ikm,
			b"HPKE-v1",
			b"KEM",
			&Self::KEM_ID.to_be_bytes(),
			&[0, 13],
			b"DeriveKeyPair",
			&[0, 64],
		] {
			xof.update(part);
		}
		let mut seed = Seed::default();
		xof.finalize_xof().read(&mut seed);
		let key = PrivateKey(ml_kem::DecapsulationKey::from_seed(seed));
		seed.as_mut_slice().zeroize();
		let public = Self::sk_to_pk(&key);
		(key, public)
	}

	fn decap(
		sk: &PrivateKey,
		_pk_sender_id: Option<&PublicKey>,
		encapped_key: &EncappedKey,
	) -> Result<SharedSecret<Self>, HpkeError> {
		Ok(SharedSecret(sk.0.decapsulate(&encapped_key.0)))
	}

	fn encap_with_rng(
		pk: &PublicKey,
		_sender_id_keypair: Option<(&PrivateKey, &PublicKey)>,
		csprng: &mut impl CryptoRng,
	) -> Result<(SharedSecret<Self>, EncappedKey), HpkeError> {
		let (ciphertext, shared_secret) = pk.0.encapsulate_with_rng(csprng);
		Ok((SharedSecret(shared_secret), EncappedKey(ciphertext)))
	}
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
		let mut seed = Seed::default();
		let key = getrandom::fill(seed.as_mut_slice())
			.map(|()| ml_kem::DecapsulationKey::from_seed(seed));
		seed.as_mut_slice().zeroize();
		Ok(Self(PrivateKey(key.map_err(|_| Error::Crypto)?)))
	}

	/// Load an expanded FIPS 203 decapsulation key (3,168 bytes:
	/// `dk_pke ‖ ek ‖ H(ek) ‖ z`).
	///
	/// # Errors
	///
	/// Returns [`Error::PublicKey`] if the key does not parse or fails the
	/// FIPS 203 hash check.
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
		let shared_secret = Zeroizing::new(self.0.0.decapsulate(&enc.0));
		Ok(Zeroizing::new(shared_secret.to_vec()))
	}

	/// The encapsulation key JWK.
	#[must_use]
	pub fn public_jwk(&self) -> Jwk {
		Jwk::new(
			JwkSuite::MlKem1024Hpke,
			self.0.0.encapsulation_key().to_bytes().to_vec(),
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
		hpke::setup_receiver::<AesGcm256, HkdfSha256, MlKem>(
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
	key: &Jwk,
	info: &[u8],
	aad: &[u8],
	plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
	if key.suite() != Suite::MlKem1024Hpke {
		return Err(Error::WrongSuite);
	}
	let key = PublicKey::from_bytes(key.public_key())
		.map_err(|_| Error::PublicKey)?;
	let mut rng = OsRng { failed: false };
	let (enc, mut ctx) = hpke::setup_sender_with_rng::<
		AesGcm256,
		HkdfSha256,
		MlKem,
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
	Ok((enc.0.to_vec(), std::mem::take(&mut *buf)))
}
