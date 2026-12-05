//! Post-quantum HPKE ([RFC 9180]) in base mode, with HKDF-SHA256 and
//! AES-256-GCM, over one of two KEMs:
//!
//! - [`MlKem1024`]: ML-KEM-1024, `KEM_ID` `0x0042` from
//!   [draft-ietf-hpke-pq]. NIST security category 5. It runs in AWS-LC,
//!   whose ML-KEM is the formally verified mlkem-native.
//! - [`FrodoKem1344`]: FrodoKEM-1344-SHAKE. NIST security category 5. HPKE
//!   has no registered codepoint for `FrodoKEM`, so this crate uses the private
//!   `KEM_ID` [`FRODOKEM_1344_KEM_ID`]. `FrodoKEM` envelopes do not
//!   interoperate with other HPKE implementations.
//!
//! The recipient picks the KEM through its key type, and [`open`] rejects an
//! envelope for any other KEM, so a sender cannot downgrade the KEM.
//!
//! # Binding context
//!
//! HPKE binds a ciphertext only to the recipient key, `info` and `aad`.
//! Callers must put the protocol, the context of the message and the manifest
//! binding into `info`, so that a ciphertext made for one use does not open
//! in another.
//!
//! [RFC 9180]: https://www.rfc-editor.org/rfc/rfc9180
//! [draft-ietf-hpke-pq]: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/

mod frodo;
mod ml_kem;

use borsh::{BorshDeserialize, BorshSerialize};
pub use frodo::{FRODOKEM_1344_KEM_ID, FrodoKem1344};
use hpke::{
	Deserializable, OpModeR, OpModeS, Serializable, aead::AesGcm256,
	kdf::HkdfSha256,
};
pub use ml_kem::MlKem1024;
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::Zeroizing;

/// The [`Envelope`] format version this crate writes and accepts.
pub const ENVELOPE_VERSION: u8 = 1;

/// Length of the seed a [`PrivateKey`] is derived from.
pub const SEED_LEN: usize = 32;

/// A KEM this crate seals to: [`MlKem1024`] or [`FrodoKem1344`].
///
/// The trait is sealed, so no other KEM can be used:
///
/// ```
/// let _ = qos_hpke::PrivateKey::<qos_hpke::MlKem1024>::from_seed(&[0; 32]);
/// let _ = qos_hpke::PrivateKey::<qos_hpke::FrodoKem1344>::from_seed(&[0; 32]);
/// ```
///
/// ```compile_fail,E0277
/// let _ = qos_hpke::PrivateKey::<hpke::kem::MlKem768>::from_seed(&[0; 32]);
/// ```
pub trait Kem: hpke::Kem + sealed::Sealed {}

impl Kem for MlKem1024 {}
impl Kem for FrodoKem1344 {}

mod sealed {
	pub trait Sealed {}

	impl Sealed for super::MlKem1024 {}
	impl Sealed for super::FrodoKem1344 {}
}

// The draft-ietf-hpke-pq key generation seed for ML-KEM, which FrodoKEM reuses
// with its own seed length N:
//   SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", N)
fn derive_seed<const N: usize>(kem_id: u16, ikm: &[u8]) -> Zeroizing<[u8; N]> {
	const LABEL: &[u8] = b"DeriveKeyPair";
	let mut hasher = Shake256::default();
	hasher.update(ikm);
	hasher.update(b"HPKE-v1");
	hasher.update(b"KEM");
	hasher.update(&kem_id.to_be_bytes());
	hasher.update(
		&u16::try_from(LABEL.len()).expect("label is short").to_be_bytes(),
	);
	hasher.update(LABEL);
	hasher.update(&u16::try_from(N).expect("seed is short").to_be_bytes());

	let mut seed = Zeroizing::new([0u8; N]);
	hasher.finalize_xof().read(&mut *seed);
	seed
}

fn seed_from_bytes<const N: usize>(
	encoded: &[u8],
) -> Result<Zeroizing<[u8; N]>, hpke::HpkeError> {
	if encoded.len() != N {
		return Err(hpke::HpkeError::IncorrectInputLength(N, encoded.len()));
	}
	let mut seed = Zeroizing::new([0u8; N]);
	seed.copy_from_slice(encoded);
	Ok(seed)
}

// hpke panics when `info.len() + 5` is 2^16 or more.
const MAX_INFO_LEN: usize = u16::MAX as usize - 5;

/// Errors from sealing and opening envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HpkeError {
	/// The envelope has a version other than [`ENVELOPE_VERSION`].
	UnsupportedVersion(u8),
	/// The envelope was sealed for a KEM other than the recipient key's.
	KemMismatch {
		/// `KEM_ID` of the recipient key.
		expected: u16,
		/// `KEM_ID` in the envelope.
		found: u16,
	},
	/// `info` is longer than 65530 bytes.
	InfoTooLong,
	/// The bytes are not a valid public key for the KEM.
	InvalidPublicKey,
	/// The envelope's `enc` is not a valid encapsulated key for the KEM.
	InvalidEncappedKey,
	/// Encapsulation or encryption failed.
	SealFailed,
	/// Decapsulation or decryption failed: the envelope, `info` or `aad`
	/// does not match what was sealed, or the key is wrong.
	OpenFailed,
}

/// An HPKE ciphertext with what the recipient needs to open it.
#[derive(
	Debug,
	Clone,
	PartialEq,
	Eq,
	BorshSerialize,
	BorshDeserialize,
	serde::Serialize,
	serde::Deserialize,
)]
pub struct Envelope {
	/// Format version, [`ENVELOPE_VERSION`].
	pub version: u8,
	/// HPKE `KEM_ID` of the KEM the envelope was sealed with.
	pub kem_id: u16,
	/// The KEM encapsulated key.
	#[serde(with = "qos_hex::serde")]
	pub enc: Vec<u8>,
	/// The AES-256-GCM ciphertext and tag.
	#[serde(with = "qos_hex::serde")]
	pub ciphertext: Vec<u8>,
}

/// An HPKE recipient key pair for the KEM `K`, derived from a seed.
pub struct PrivateKey<K: Kem> {
	private: K::PrivateKey,
}

impl<K: Kem> PrivateKey<K> {
	/// Derives the key pair from `seed` with the KEM's `DeriveKeyPair`.
	/// The same seed always gives the same key pair, so callers only need to
	/// store the seed.
	#[must_use]
	pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
		let (private, _) = K::derive_keypair(seed);
		Self { private }
	}

	/// The public key of this pair.
	#[must_use]
	pub fn public_key(&self) -> PublicKey<K> {
		PublicKey(K::sk_to_pk(&self.private))
	}
}

/// An HPKE recipient public key for the KEM `K`.
pub struct PublicKey<K: Kem>(K::PublicKey);

impl<K: Kem> PublicKey<K> {
	/// Decodes a public key from its HPKE serialization.
	///
	/// # Errors
	///
	/// Returns [`HpkeError::InvalidPublicKey`] if `bytes` has the wrong
	/// length or is not a valid key for the KEM.
	pub fn from_bytes(bytes: &[u8]) -> Result<Self, HpkeError> {
		K::PublicKey::from_bytes(bytes)
			.map(Self)
			.map_err(|_| HpkeError::InvalidPublicKey)
	}

	/// The HPKE serialization of the public key.
	#[must_use]
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = vec![0; K::PublicKey::size()];
		self.0.write_exact(&mut bytes);
		bytes
	}
}

/// Encrypts `plaintext` to `recipient`, bound to `info` and `aad`.
///
/// `info` must carry the protocol, the context of the message and the
/// manifest binding; see the [crate docs](crate#binding-context).
///
/// # Errors
///
/// Returns [`HpkeError::InfoTooLong`] if `info` is longer than 65530 bytes,
/// and [`HpkeError::SealFailed`] if encapsulation or encryption fails.
pub fn seal<K: Kem>(
	recipient: &PublicKey<K>,
	info: &[u8],
	aad: &[u8],
	plaintext: &[u8],
) -> Result<Envelope, HpkeError> {
	if info.len() > MAX_INFO_LEN {
		return Err(HpkeError::InfoTooLong);
	}
	let (enc, ciphertext) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, K>(
		&OpModeS::Base,
		&recipient.0,
		info,
		plaintext,
		aad,
	)
	.map_err(|_| HpkeError::SealFailed)?;
	let mut enc_bytes = vec![0; K::EncappedKey::size()];
	enc.write_exact(&mut enc_bytes);

	Ok(Envelope {
		version: ENVELOPE_VERSION,
		kem_id: K::KEM_ID,
		enc: enc_bytes,
		ciphertext,
	})
}

/// Decrypts `envelope` with `recipient`, checking `info` and `aad`.
///
/// # Errors
///
/// Returns [`HpkeError::UnsupportedVersion`] or [`HpkeError::KemMismatch`]
/// if the envelope is not a version 1 envelope for `K`,
/// [`HpkeError::InfoTooLong`] if `info` is longer than 65530 bytes,
/// [`HpkeError::InvalidEncappedKey`] if `enc` is malformed, and
/// [`HpkeError::OpenFailed`] if decryption fails.
pub fn open<K: Kem>(
	recipient: &PrivateKey<K>,
	info: &[u8],
	aad: &[u8],
	envelope: &Envelope,
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
	if envelope.version != ENVELOPE_VERSION {
		return Err(HpkeError::UnsupportedVersion(envelope.version));
	}
	if envelope.kem_id != K::KEM_ID {
		return Err(HpkeError::KemMismatch {
			expected: K::KEM_ID,
			found: envelope.kem_id,
		});
	}
	if info.len() > MAX_INFO_LEN {
		return Err(HpkeError::InfoTooLong);
	}
	let enc = K::EncappedKey::from_bytes(&envelope.enc)
		.map_err(|_| HpkeError::InvalidEncappedKey)?;

	hpke::single_shot_open::<AesGcm256, HkdfSha256, K>(
		&OpModeR::Base,
		&recipient.private,
		&enc,
		info,
		&envelope.ciphertext,
		aad,
	)
	.map(Zeroizing::new)
	.map_err(|_| HpkeError::OpenFailed)
}
