//! FrodoKEM-1344-SHAKE as an HPKE KEM, modelled on hpke's ML-KEM KEMs.

use frodo_kem_rs::{Algorithm, Ciphertext, DecryptionKey, EncryptionKey};
use hpke::{
	Deserializable, HpkeError, Kem, Serializable, kem::SharedSecret,
	rand_core::CryptoRng,
};
use hybrid_array::{
	Array,
	sizes::{U32, U112, U21520, U21696},
	typenum::Unsigned,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

/// The `KEM_ID` this crate uses for [`FrodoKem1344`].
///
/// This is a private, non-standard codepoint: IANA has not registered an HPKE
/// `KEM_ID` for `FrodoKEM`. It feeds the HPKE suite IDs, so other HPKE
/// implementations cannot open or produce FrodoKEM-1344 envelopes from this
/// crate.
pub const FRODOKEM_1344_KEM_ID: u16 = 0xF344;

const ALGORITHM: Algorithm = Algorithm::FrodoKem1344Shake;

/// Byte length of the FrodoKEM-1344 key generation seed `s || seedSE || z`.
type SeedLen = U112;

/// FrodoKEM-1344-SHAKE, NIST security category 5, as an HPKE KEM with the
/// private `KEM_ID` [`FRODOKEM_1344_KEM_ID`].
///
/// Only base and PSK modes work: the KEM has no authenticated mode.
pub struct FrodoKem1344;

/// A FrodoKEM-1344 private key. It serializes to its key generation seed.
#[derive(Clone)]
pub struct PrivateKey {
	seed: Zeroizing<[u8; SeedLen::USIZE]>,
	decryption_key: DecryptionKey,
}

impl PrivateKey {
	fn from_seed(
		seed: Zeroizing<[u8; SeedLen::USIZE]>,
	) -> (PrivateKey, PublicKey) {
		let (encryption_key, decryption_key) = ALGORITHM
			.generate_keypair_from_seed(&seed[..])
			.expect("seed has the FrodoKEM-1344 key seed length");
		(PrivateKey { seed, decryption_key }, PublicKey(encryption_key))
	}
}

impl ConstantTimeEq for PrivateKey {
	fn ct_eq(&self, other: &Self) -> Choice {
		self.seed[..].ct_eq(&other.seed[..])
	}
}

impl Serializable for PrivateKey {
	type OutputSize = SeedLen;

	fn write_exact(&self, buf: &mut [u8]) {
		buf.copy_from_slice(&*self.seed);
	}
}

impl Deserializable for PrivateKey {
	fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
		Ok(PrivateKey::from_seed(crate::seed_from_bytes(encoded)?).0)
	}
}

/// A FrodoKEM-1344 public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(EncryptionKey);

impl Serializable for PublicKey {
	type OutputSize = U21520;

	fn write_exact(&self, buf: &mut [u8]) {
		buf.copy_from_slice(self.0.value());
	}
}

impl Deserializable for PublicKey {
	fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
		EncryptionKey::from_bytes(ALGORITHM, encoded)
			.map(PublicKey)
			.map_err(|_| HpkeError::ValidationError)
	}
}

/// A FrodoKEM-1344 ciphertext.
#[derive(Clone)]
pub struct EncappedKey(Ciphertext);

impl Serializable for EncappedKey {
	type OutputSize = U21696;

	fn write_exact(&self, buf: &mut [u8]) {
		buf.copy_from_slice(self.0.value());
	}
}

impl Deserializable for EncappedKey {
	fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
		Ciphertext::from_bytes(ALGORITHM, encoded)
			.map(EncappedKey)
			.map_err(|_| HpkeError::ValidationError)
	}
}

fn shared_secret(
	secret: &frodo_kem_rs::SharedSecret,
) -> SharedSecret<FrodoKem1344> {
	SharedSecret(
		Array::try_from(secret.value())
			.expect("FrodoKEM-1344 shared secret is 32 bytes"),
	)
}

impl Kem for FrodoKem1344 {
	type PublicKey = PublicKey;
	type PrivateKey = PrivateKey;
	type EncappedKey = EncappedKey;
	type NSecret = U32;

	const KEM_ID: u16 = FRODOKEM_1344_KEM_ID;

	fn sk_to_pk(sk: &PrivateKey) -> PublicKey {
		PublicKey(
			EncryptionKey::try_from(&sk.decryption_key).expect(
				"FrodoKEM-1344 decryption key holds its encryption key",
			),
		)
	}

	fn derive_keypair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
		PrivateKey::from_seed(crate::derive_seed(FRODOKEM_1344_KEM_ID, ikm))
	}

	fn decap(
		sk_recip: &PrivateKey,
		pk_sender_id: Option<&PublicKey>,
		encapped_key: &EncappedKey,
	) -> Result<SharedSecret<Self>, HpkeError> {
		if pk_sender_id.is_some() {
			return Err(HpkeError::DecapError);
		}
		// Never `decapsulate`: it also returns the recovered message, which
		// was a key-recovery oracle before frodo-kem-rs 0.9.2.
		let secret = sk_recip
			.decryption_key
			.decapsulate_shared_secret(&encapped_key.0)
			.map_err(|_| HpkeError::DecapError)?;
		Ok(shared_secret(&secret))
	}

	fn encap_with_rng(
		pk_recip: &PublicKey,
		sender_id_keypair: Option<(&PrivateKey, &PublicKey)>,
		csprng: &mut impl CryptoRng,
	) -> Result<(SharedSecret<Self>, EncappedKey), HpkeError> {
		if sender_id_keypair.is_some() {
			return Err(HpkeError::EncapError);
		}
		let (ciphertext, secret) = pk_recip
			.0
			.encapsulate_with_rng(csprng)
			.map_err(|_| HpkeError::EncapError)?;
		Ok((shared_secret(&secret), EncappedKey(ciphertext)))
	}
}
