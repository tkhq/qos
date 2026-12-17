//! HPKE base mode (RFC 9180) with ML-KEM-1024+P-384,
//! HKDF-SHA384 and AES-256-GCM. One seal per encapsulation.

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
use std::{
	fmt::{self, Debug, Formatter},
	sync::Arc,
};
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
const PUBLIC_KEY_LEN: usize = 1665;

/// An encapsulation and its authenticated ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedMessage {
	enc: Box<[u8; ENC_LEN]>,
	ciphertext: Vec<u8>,
}

impl SealedMessage {
	/// Load a transmitted encapsulation and ciphertext.
	///
	/// # Errors
	///
	/// Rejects a malformed length or a missing authentication tag.
	pub fn from_parts(enc: &[u8], ciphertext: Vec<u8>) -> Result<Self, Error> {
		if ciphertext.len() < AeadTag::<AesGcm256>::size() {
			return Err(Error::Decryption);
		}
		Ok(Self {
			enc: Box::new(enc.try_into().map_err(|_| Error::Decryption)?),
			ciphertext,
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
pub struct EncapsulationKey(Arc<PublicKey>);

impl PartialEq for EncapsulationKey {
	fn eq(&self, other: &Self) -> bool {
		self.0 == other.0
	}
}

impl Eq for EncapsulationKey {}

impl Debug for EncapsulationKey {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		f.debug_tuple("EncapsulationKey")
			.field(&crate::sha_256(&self.to_bytes()))
			.finish()
	}
}

impl EncapsulationKey {
	/// Validate both components of a hybrid recipient key.
	///
	/// # Errors
	///
	/// Rejects invalid ML-KEM keys or P-384 points.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
		PublicKey::from_bytes(bytes)
			.map(|key| Self(Arc::new(key)))
			.map_err(|_| Error::PublicKey)
	}

	/// The raw hybrid public key.
	#[must_use]
	pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
		self.0.to_bytes().into()
	}
}

/// An ML-KEM-1024+P-384 decapsulation key.
pub struct DecapsulationKey(PrivateKey);

impl DecapsulationKey {
	/// Generate a key pair from operating system randomness.
	///
	/// # Errors
	///
	/// Fails if OS randomness is unavailable.
	pub fn generate() -> Result<Self, Error> {
		let mut seed = Zeroizing::new([0u8; 32]);
		getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::Crypto)?;
		Self::from_seed(&seed).map_err(|_| Error::Crypto)
	}

	/// Load a key from a secret, uniformly random 32-byte seed.
	///
	/// # Errors
	///
	/// Rejects an invalid seed.
	pub fn from_seed(bytes: &[u8; 32]) -> Result<Self, Error> {
		PrivateKey::from_bytes(bytes).map(Self).map_err(|_| Error::PublicKey)
	}

	/// Derive the corresponding recipient key.
	#[must_use]
	pub fn public_key(&self) -> EncapsulationKey {
		EncapsulationKey(Arc::new(MlKem1024P384::sk_to_pk(&self.0)))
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

impl Debug for DecapsulationKey {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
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
		>(&OpModeS::Base, &self.0, info, rng)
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
mod tests {
	use super::{DecapsulationKey, EncapsulationKey, Error, SealedMessage};
	use crate::test_vectors::{hex, kat};
	use ::hpke::rand_core::{TryCryptoRng, TryRng};
	use std::convert::Infallible;

	// From <https://github.com/hpkewg/hpke-pq/blob/11b5b9541e9976fc9ce25902011d20dacc089066/test-vectors.json>.
	#[test]
	fn hpke_matches_the_draft_ietf_hpke_pq_vector() {
		for test in kat("hpke_mlkem1024_p384") {
			let key = DecapsulationKey::from_seed(
				&hex(&test["skRm"]).try_into().unwrap(),
			)
			.unwrap();
			let public_key = hex(&test["pkRm"]);
			assert_eq!(key.public_key().to_bytes().as_slice(), public_key);

			let mut rng = FixedRng(hex(&test["ikmE"]).into_iter());
			let info = hex(&test["info"]);
			let aad = hex(&test["aad"]);
			let plaintext = hex(&test["pt"]);

			let sealed = EncapsulationKey::from_bytes(&public_key)
				.unwrap()
				.seal_with_rng(&info, &aad, &plaintext, &mut rng)
				.unwrap();
			let enc = sealed.enc();
			let ciphertext = sealed.ciphertext();
			assert_eq!(enc, hex(&test["enc"]));
			assert_eq!(ciphertext, hex(&test["ct"]));
			let received =
				SealedMessage::from_parts(enc, ciphertext.to_vec()).unwrap();
			let opened = key.open(&info, &aad, &received).unwrap();
			assert_eq!(opened.as_slice(), plaintext);
			for (field, enc, info, aad, ciphertext) in [
				("enc", &enc[1..], &info[..], &aad[..], ciphertext),
				("info", enc, &info[1..], &aad, ciphertext),
				("aad", enc, &info, &aad[1..], ciphertext),
				("ciphertext", enc, &info, &aad, &ciphertext[1..]),
			] {
				assert_eq!(
					SealedMessage::from_parts(enc, ciphertext.to_vec())
						.and_then(|message| key.open(info, aad, &message)),
					Err(Error::Decryption),
					"truncated {field}"
				);
			}

			let other = DecapsulationKey::generate().unwrap();
			assert_eq!(
				other.open(&info, &aad, &sealed),
				Err(Error::Decryption)
			);
		}
	}

	struct FixedRng(std::vec::IntoIter<u8>);

	impl TryRng for FixedRng {
		type Error = Infallible;

		fn try_next_u32(&mut self) -> Result<u32, Infallible> {
			unimplemented!()
		}

		fn try_next_u64(&mut self) -> Result<u64, Infallible> {
			unimplemented!()
		}

		fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
			dst.fill_with(|| self.0.next().unwrap());
			Ok(())
		}
	}

	impl TryCryptoRng for FixedRng {}

	#[test]
	fn decapsulation_key_debug_is_redacted() {
		let recipient = DecapsulationKey::generate().unwrap();
		assert_eq!(format!("{recipient:?}"), "DecapsulationKey(..)");
	}
}
