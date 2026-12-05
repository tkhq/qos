//! ML-KEM-1024 as an HPKE KEM, backed by AWS-LC's ML-KEM (mlkem-native).

use aws_lc_rs::kem::{
	Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_1024,
};
use hpke::{
	Deserializable, HpkeError, Kem, Serializable, kem::SharedSecret,
	rand_core::CryptoRng,
};
use hybrid_array::{
	Array,
	sizes::{U32, U64, U1568},
	typenum::Unsigned,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

/// The HPKE `KEM_ID` of ML-KEM-1024 from draft-ietf-hpke-pq.
const KEM_ID: u16 = 0x0042;

/// Byte length of the ML-KEM key generation seed `d || z`.
type SeedLen = U64;
/// Byte length of an ML-KEM-1024 encapsulation key, and of a ciphertext.
type KeyLen = U1568;

/// ML-KEM-1024, NIST security category 5, as the HPKE KEM `0x0042` from
/// [draft-ietf-hpke-pq].
///
/// Key generation, encapsulation and decapsulation run in AWS-LC, whose
/// ML-KEM is mlkem-native, and give the same bytes as `hpke::kem::MlKem1024`.
/// Encapsulation draws its randomness from AWS-LC's own RNG and ignores the
/// RNG that hpke passes in.
///
/// Only base and PSK modes work: the KEM has no authenticated mode.
///
/// [draft-ietf-hpke-pq]: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/
pub struct MlKem1024;

/// An ML-KEM-1024 private key. It serializes to its key generation seed.
pub struct PrivateKey {
	seed: Zeroizing<[u8; SeedLen::USIZE]>,
	decapsulation_key: DecapsulationKey,
	public_key: PublicKey,
}

impl PrivateKey {
	fn from_seed(seed: Zeroizing<[u8; SeedLen::USIZE]>) -> PrivateKey {
		let (public_key, decapsulation_key) = keygen::from_seed(&seed)
			.expect("AWS-LC derives an ML-KEM-1024 key pair from any seed");
		PrivateKey {
			seed,
			decapsulation_key,
			public_key: PublicKey(public_key),
		}
	}
}

impl Clone for PrivateKey {
	fn clone(&self) -> Self {
		PrivateKey::from_seed(self.seed.clone())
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
		Ok(PrivateKey::from_seed(seed))
	}
}

/// An ML-KEM-1024 public key, i.e. an encapsulation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(Array<u8, KeyLen>);

impl Serializable for PublicKey {
	type OutputSize = KeyLen;

	fn write_exact(&self, buf: &mut [u8]) {
		buf.copy_from_slice(&self.0);
	}
}

impl Deserializable for PublicKey {
	fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
		let bytes: Array<u8, KeyLen> =
			Array::try_from(encoded).map_err(|_| {
				HpkeError::IncorrectInputLength(KeyLen::USIZE, encoded.len())
			})?;
		// The FIPS 203 encapsulation key modulus check, which AWS-LC only
		// runs inside encapsulation: every 12-bit coefficient of the encoded
		// vector before the 32-byte seed rho is below q = 3329.
		let in_range = bytes[..KeyLen::USIZE - 32].chunks_exact(3).all(|b| {
			let low = u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8);
			let high = u16::from(b[1] >> 4) | (u16::from(b[2]) << 4);
			low < 3329 && high < 3329
		});
		if !in_range {
			return Err(HpkeError::ValidationError);
		}
		Ok(PublicKey(bytes))
	}
}

/// An ML-KEM-1024 ciphertext.
#[derive(Clone)]
pub struct EncappedKey(Array<u8, KeyLen>);

impl Serializable for EncappedKey {
	type OutputSize = KeyLen;

	fn write_exact(&self, buf: &mut [u8]) {
		buf.copy_from_slice(&self.0);
	}
}

impl Deserializable for EncappedKey {
	fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
		Array::try_from(encoded).map(EncappedKey).map_err(|_| {
			HpkeError::IncorrectInputLength(KeyLen::USIZE, encoded.len())
		})
	}
}

fn shared_secret(
	secret: &aws_lc_rs::kem::SharedSecret,
) -> SharedSecret<MlKem1024> {
	SharedSecret(
		Array::try_from(secret.as_ref())
			.expect("ML-KEM-1024 shared secret is 32 bytes"),
	)
}

impl Kem for MlKem1024 {
	type PublicKey = PublicKey;
	type PrivateKey = PrivateKey;
	type EncappedKey = EncappedKey;
	type NSecret = U32;

	const KEM_ID: u16 = KEM_ID;

	fn sk_to_pk(sk: &PrivateKey) -> PublicKey {
		sk.public_key.clone()
	}

	// From draft-ietf-hpke-pq:
	//   seed = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 64)
	//   (ek, dk) = ML-KEM.KeyGen_internal(d = seed[..32], z = seed[32..])
	fn derive_keypair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
		let private = PrivateKey::from_seed(crate::derive_seed(KEM_ID, ikm));
		let public = private.public_key.clone();
		(private, public)
	}

	fn decap(
		sk_recip: &PrivateKey,
		pk_sender_id: Option<&PublicKey>,
		encapped_key: &EncappedKey,
	) -> Result<SharedSecret<Self>, HpkeError> {
		if pk_sender_id.is_some() {
			return Err(HpkeError::DecapError);
		}
		let secret = sk_recip
			.decapsulation_key
			.decapsulate(Ciphertext::from(&encapped_key.0[..]))
			.map_err(|_| HpkeError::DecapError)?;
		Ok(shared_secret(&secret))
	}

	fn encap_with_rng(
		pk_recip: &PublicKey,
		sender_id_keypair: Option<(&PrivateKey, &PublicKey)>,
		_csprng: &mut impl CryptoRng,
	) -> Result<(SharedSecret<Self>, EncappedKey), HpkeError> {
		if sender_id_keypair.is_some() {
			return Err(HpkeError::EncapError);
		}
		let (ciphertext, secret) =
			EncapsulationKey::new(&ML_KEM_1024, &pk_recip.0)
				.and_then(|key| key.encapsulate().map_err(Into::into))
				.map_err(|_| HpkeError::EncapError)?;
		let ciphertext = Array::try_from(ciphertext.as_ref())
			.map_err(|_| HpkeError::EncapError)?;
		Ok((shared_secret(&secret), EncappedKey(ciphertext)))
	}
}

/// Deterministic ML-KEM-1024 key generation, which aws-lc-rs does not expose.
#[allow(unsafe_code, reason = "aws-lc-rs has no seeded ML-KEM key generation")]
mod keygen {
	use core::ptr;

	use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_1024};
	use aws_lc_sys::{
		EVP_PKEY, EVP_PKEY_CTX, EVP_PKEY_CTX_free, EVP_PKEY_CTX_kem_set_params,
		EVP_PKEY_CTX_new_id, EVP_PKEY_KEM, EVP_PKEY_free,
		EVP_PKEY_get_raw_private_key, EVP_PKEY_get_raw_public_key,
		EVP_PKEY_keygen_deterministic, EVP_PKEY_keygen_init, NID_MLKEM1024,
	};
	use hybrid_array::{Array, typenum::Unsigned};
	use zeroize::Zeroizing;

	use super::{KeyLen, SeedLen};

	/// Byte length of an expanded ML-KEM-1024 decapsulation key.
	const EXPANDED_KEY_LEN: usize = 3168;

	struct Context(*mut EVP_PKEY_CTX);

	impl Drop for Context {
		fn drop(&mut self) {
			// SAFETY: the pointer came from `EVP_PKEY_CTX_new_id`, is not null,
			// and nothing else owns or frees it.
			unsafe { EVP_PKEY_CTX_free(self.0) }
		}
	}

	struct Key(*mut EVP_PKEY);

	impl Drop for Key {
		fn drop(&mut self) {
			// SAFETY: the pointer came from a successful
			// `EVP_PKEY_keygen_deterministic`, and nothing else owns or frees it.
			unsafe { EVP_PKEY_free(self.0) }
		}
	}

	/// Runs ML-KEM.KeyGen_internal on the seed `d || z`, returning the
	/// encapsulation key and the decapsulation key, or `None` if AWS-LC
	/// fails, which it only does when it cannot allocate.
	pub(super) fn from_seed(
		seed: &[u8; SeedLen::USIZE],
	) -> Option<(Array<u8, KeyLen>, DecapsulationKey)> {
		// SAFETY: `EVP_PKEY_CTX_new_id` takes no pointers but the null engine.
		let context =
			unsafe { EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, ptr::null_mut()) };
		if context.is_null() {
			return None;
		}
		let context = Context(context);

		// SAFETY: `context.0` is a live context that this function owns.
		let initialized = unsafe {
			EVP_PKEY_keygen_init(context.0) == 1
				&& EVP_PKEY_CTX_kem_set_params(context.0, NID_MLKEM1024) == 1
		};
		if !initialized {
			return None;
		}

		let mut key = ptr::null_mut();
		let mut seed_len = seed.len();
		// SAFETY: `context.0` is a live keygen context for ML-KEM-1024,
		// `key` is a null out pointer that AWS-LC fills with a new key only on
		// success, and `seed` is valid for `seed_len` bytes, which AWS-LC
		// checks against the 64-byte ML-KEM seed length.
		if unsafe {
			EVP_PKEY_keygen_deterministic(
				context.0,
				&raw mut key,
				seed.as_ptr(),
				&raw mut seed_len,
			)
		} != 1
		{
			return None;
		}
		let key = Key(key);

		let mut public_key = Array::<u8, KeyLen>::default();
		let mut public_len = public_key.len();
		let mut private_key = Zeroizing::new([0u8; EXPANDED_KEY_LEN]);
		let mut private_len = private_key.len();
		// SAFETY: `key.0` is a live ML-KEM-1024 key, and each buffer is
		// writable for the length passed with it. AWS-LC writes at most that
		// many bytes and stores the count it wrote in the length.
		let written = unsafe {
			EVP_PKEY_get_raw_public_key(
				key.0,
				public_key.as_mut_ptr(),
				&raw mut public_len,
			) == 1 && EVP_PKEY_get_raw_private_key(
				key.0,
				private_key.as_mut_ptr(),
				&raw mut private_len,
			) == 1
		};
		if !written {
			return None;
		}
		let decapsulation_key =
			DecapsulationKey::new(&ML_KEM_1024, &private_key[..]).ok()?;
		Some((public_key, decapsulation_key))
	}
}
