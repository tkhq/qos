//! FrodoKEM-640-SHAKE as an HPKE KEM, modelled on hpke's ML-KEM KEMs.

use frodo_kem_rs::{Algorithm, Ciphertext, DecryptionKey, EncryptionKey};
use hpke::{
	Deserializable, HpkeError, Kem, Serializable, kem::SharedSecret,
	rand_core::CryptoRng,
};
use hybrid_array::{
	Array,
	sizes::{U16, U64, U9616, U9752},
	typenum::Unsigned,
};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

/// The `KEM_ID` this crate uses for [`FrodoKem640`].
///
/// This is a private, non-standard codepoint: IANA has not registered an HPKE
/// `KEM_ID` for `FrodoKEM`. It feeds the HPKE suite IDs, so other HPKE
/// implementations cannot open or produce FrodoKEM-640 envelopes from this
/// crate.
pub const FRODOKEM_640_KEM_ID: u16 = 0xF640;

const ALGORITHM: Algorithm = Algorithm::FrodoKem640Shake;

/// Byte length of the FrodoKEM-640 key generation seed `s || seedSE || z`.
type SeedLen = U64;

/// FrodoKEM-640-SHAKE, NIST security category 1, as an HPKE KEM with the
/// private `KEM_ID` [`FRODOKEM_640_KEM_ID`].
///
/// Only base and PSK modes work: the KEM has no authenticated mode.
pub struct FrodoKem640;

/// A FrodoKEM-640 private key. It serializes to its key generation seed.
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
			.expect("seed has the FrodoKEM-640 key seed length");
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
		if encoded.len() != SeedLen::USIZE {
			return Err(HpkeError::IncorrectInputLength(
				SeedLen::USIZE,
				encoded.len(),
			));
		}
		let mut seed = Zeroizing::new([0u8; SeedLen::USIZE]);
		seed.copy_from_slice(encoded);
		Ok(PrivateKey::from_seed(seed).0)
	}
}

/// A FrodoKEM-640 public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(EncryptionKey);

impl Serializable for PublicKey {
	type OutputSize = U9616;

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

/// A FrodoKEM-640 ciphertext.
#[derive(Clone)]
pub struct EncappedKey(Ciphertext);

impl Serializable for EncappedKey {
	type OutputSize = U9752;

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
) -> SharedSecret<FrodoKem640> {
	SharedSecret(
		Array::try_from(secret.value())
			.expect("FrodoKEM-640 shared secret is 16 bytes"),
	)
}

impl Kem for FrodoKem640 {
	type PublicKey = PublicKey;
	type PrivateKey = PrivateKey;
	type EncappedKey = EncappedKey;
	type NSecret = U16;

	const KEM_ID: u16 = FRODOKEM_640_KEM_ID;

	fn sk_to_pk(sk: &PrivateKey) -> PublicKey {
		PublicKey(
			EncryptionKey::try_from(&sk.decryption_key)
				.expect("FrodoKEM-640 decryption key holds its encryption key"),
		)
	}

	// As draft-ietf-hpke-pq does for ML-KEM:
	//   seed = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 64)
	//   (ek, dk) = FrodoKEM.KeyGen(seed)
	fn derive_keypair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
		const LABEL: &[u8] = b"DeriveKeyPair";
		let mut hasher = Shake256::default();
		hasher.update(ikm);
		hasher.update(b"HPKE-v1");
		hasher.update(b"KEM");
		hasher.update(&FRODOKEM_640_KEM_ID.to_be_bytes());
		hasher.update(
			&u16::try_from(LABEL.len()).expect("label is short").to_be_bytes(),
		);
		hasher.update(LABEL);
		hasher.update(&SeedLen::U16.to_be_bytes());

		let mut seed = Zeroizing::new([0u8; SeedLen::USIZE]);
		hasher.finalize_xof().read(&mut *seed);
		PrivateKey::from_seed(seed)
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
