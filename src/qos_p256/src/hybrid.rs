//! Hybrid post-quantum encryption: ML-KEM-768 encapsulation alongside the
//! existing P-256 ECDH.
//!
//! # Why
//!
//! [`crate::encrypt`] protects a payload with P-256 ECDH. That is sound against
//! a classical adversary and offers no protection against a quantum one, and
//! the exposure is not symmetric with signing. A forged signature requires a
//! quantum computer *at the moment of signing*; a recorded ciphertext can be
//! decrypted at any point in the future, because the ephemeral public key
//! travels with it and the ECDH shared secret is recoverable from it.
//!
//! That matters here more than it would in most places, because of what QOS
//! encrypts with this construction: quorum key shares and the master seed
//! itself (`qos_core::protocol::services::genesis`,
//! `qos_core::protocol::services::key`). An adversary who captures one of those
//! envelopes today and waits recovers the root of the key hierarchy. Rotating
//! keys afterwards does not help — the bytes are already gone. This is the
//! "harvest now, decrypt later" case, and it is the reason NIST and the IETF
//! put hybrid key establishment ahead of post-quantum signatures.
//!
//! # Construction
//!
//! Both shared secrets go into the key-derivation step, so the result is at
//! least as strong as the stronger of the two:
//!
//! ```text
//! ecdh_ss   = ECDH(ephemeral_p256_sk, receiver_p256_pk)
//! (ct, pq_ss) = ML-KEM-768.Encapsulate(receiver_ml_kem_ek)
//! pre_image = sender_p256_pk || receiver_p256_pk || ecdh_ss || pq_ss
//! key       = HMAC-SHA512(key = pre_image, msg = QOS_HYBRID_HMAC_MESSAGE)[..32]
//! AAD       = sender_p256_pk || len || receiver_p256_pk || len || ct || len
//! ```
//!
//! Three properties are deliberate:
//!
//! 1. **Both secrets sit in the HMAC key position.** Breaking P-256 alone
//!    leaves an attacker unable to compute the key without `pq_ss`, and
//!    breaking ML-KEM alone leaves them needing `ecdh_ss`. Security is the
//!    max of the two, not the min.
//! 2. **The ML-KEM ciphertext is bound into the AAD**, so an attacker cannot
//!    swap in a ciphertext of their own without failing authentication.
//! 3. **The classical half is unchanged.** We reuse the same ECDH, the same
//!    HMAC-SHA512-as-PRF shape and the same AES-256-GCM as
//!    [`crate::encrypt`], with a distinct domain-separation tag. Nothing about
//!    the existing security argument is weakened; this only adds to it.
//!
//! # Wire compatibility
//!
//! [`crate::encrypt::Envelope`] carries no version or suite field, so a hybrid
//! envelope cannot be expressed in it. [`HybridEnvelope`] is therefore a
//! separate borsh type, and [`decrypt_any`] distinguishes the two by structure
//! rather than by a flag. See [`looks_like_legacy_envelope`].
//!
//! # Status
//!
//! This is a proposal implementation. `ml-kem` states that it "has never been
//! independently audited", which is a real objection for code that guards a
//! master seed; `libcrux-ml-kem` is formally verified and is the alternative
//! worth weighing. Choosing between them is a maintainer decision, not one this
//! module makes — the construction here is independent of which crate provides
//! ML-KEM-768.

use aes_gcm::{
	Aes256Gcm, Nonce,
	aead::{Aead, KeyInit, Payload},
};
use borsh::{BorshDeserialize, BorshSerialize};
use hmac::{Hmac, Mac};
use ml_kem::{
	Ciphertext, MlKem768,
	kem::{Decapsulate, Encapsulate, Kem},
};
use p256::{
	PublicKey, SecretKey,
	ecdh::diffie_hellman,
	elliptic_curve::{Generate, sec1::ToSec1Point},
};
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

use crate::{P256Error, PUB_KEY_LEN_UNCOMPRESSED, bytes_os_rng};

type HmacSha512 = Hmac<Sha512>;

/// Domain separation for the hybrid key derivation. Deliberately distinct from
/// the classical `qos_encryption_hmac_message`, so a key derived for one
/// construction can never collide with the other.
const QOS_HYBRID_HMAC_MESSAGE: &[u8] =
	b"qos_hybrid_ml_kem_768_p256_hmac_message";

/// AES-256 key length in bytes.
const AES256_KEY_LEN: usize = 32;
/// AES-GCM nonce length in bytes.
const NONCE_LEN: usize = 12;

/// Length of an ML-KEM-768 ciphertext, per FIPS 203.
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;
/// Length of an ML-KEM-768 encapsulation (public) key, per FIPS 203.
pub const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1184;

/// Serialized size of a legacy [`crate::encrypt::Envelope`] with an empty
/// message: 12-byte nonce, 65-byte SEC1 point, 4-byte borsh length prefix.
const LEGACY_ENVELOPE_OVERHEAD: usize = NONCE_LEN + 65 + 4;
/// Offset of the SEC1 tag byte within a serialized legacy envelope.
const LEGACY_SEC1_TAG_OFFSET: usize = NONCE_LEN;
/// SEC1 tag for an uncompressed point. A legacy envelope always has this byte
/// at [`LEGACY_SEC1_TAG_OFFSET`], because `PublicKey::from_sec1_bytes` rejects
/// a 65-byte input that does not start with it.
const SEC1_UNCOMPRESSED_TAG: u8 = 0x04;

/// Envelope for a hybrid-encrypted message.
#[derive(BorshDeserialize, BorshSerialize, Debug)]
pub struct HybridEnvelope {
	/// Nonce for the AES-GCM cipher.
	pub nonce: [u8; NONCE_LEN],
	/// Ephemeral P-256 public key, SEC1 encoded, uncompressed.
	pub ephemeral_sender_public: [u8; PUB_KEY_LEN_UNCOMPRESSED as usize],
	/// ML-KEM-768 ciphertext encapsulating the post-quantum shared secret.
	pub ml_kem_ciphertext: Vec<u8>,
	/// The message, encrypted under AES-256-GCM.
	pub encrypted_message: Vec<u8>,
}

/// Whether `bytes` is structurally a legacy [`crate::encrypt::Envelope`].
///
/// A legacy envelope is exactly `nonce || sec1_point || len || message`, with
/// borsh writing the fixed-size arrays unprefixed. Two invariants pin it down:
/// the SEC1 tag at [`LEGACY_SEC1_TAG_OFFSET`] must be `0x04`, and the total
/// length must equal the overhead plus the declared message length.
///
/// This is a routing hint, not a security boundary. [`decrypt_any`] tries the
/// legacy path first and falls through on failure, so a hybrid envelope that
/// happened to satisfy these invariants would still decrypt correctly — the
/// legacy attempt fails AES-GCM authentication and the hybrid path then runs.
#[must_use]
pub fn looks_like_legacy_envelope(bytes: &[u8]) -> bool {
	if bytes.len() < LEGACY_ENVELOPE_OVERHEAD {
		return false;
	}
	if bytes[LEGACY_SEC1_TAG_OFFSET] != SEC1_UNCOMPRESSED_TAG {
		return false;
	}
	let len_at = NONCE_LEN + 65;
	let Ok(len_bytes) = <[u8; 4]>::try_from(&bytes[len_at..len_at + 4]) else {
		return false;
	};
	let declared = u32::from_le_bytes(len_bytes) as usize;
	bytes
		.len()
		.checked_sub(LEGACY_ENVELOPE_OVERHEAD)
		.is_some_and(|actual| actual == declared)
}

/// The receiver's hybrid public key: a P-256 point plus an ML-KEM-768
/// encapsulation key.
pub struct HybridPublic {
	p256: PublicKey,
	ml_kem: ml_kem::EncapsulationKey768,
}

/// The receiver's hybrid secret key.
pub struct HybridPair {
	p256: SecretKey,
	ml_kem: ml_kem::DecapsulationKey768,
}

impl HybridPair {
	/// Generate a fresh hybrid keypair.
	#[must_use]
	pub fn generate() -> Self {
		let (ml_kem, _) = MlKem768::generate_keypair();
		Self { p256: SecretKey::generate(), ml_kem }
	}

	/// The matching public key.
	#[must_use]
	pub fn public_key(&self) -> HybridPublic {
		HybridPublic {
			p256: self.p256.public_key(),
			ml_kem: self.ml_kem.encapsulation_key().clone(),
		}
	}

	/// Decrypt a hybrid envelope.
	///
	/// # Errors
	///
	/// Returns [`P256Error`] if the envelope cannot be deserialized, the
	/// ML-KEM ciphertext is the wrong length, or authenticated decryption
	/// fails.
	pub fn decrypt(
		&self,
		serialized_envelope: &[u8],
	) -> Result<Vec<u8>, P256Error> {
		let HybridEnvelope {
			nonce,
			ephemeral_sender_public,
			ml_kem_ciphertext,
			encrypted_message,
		} = HybridEnvelope::try_from_slice(serialized_envelope)
			.map_err(|_| P256Error::FailedToDeserializeEnvelope)?;

		if ml_kem_ciphertext.len() != ML_KEM_768_CIPHERTEXT_LEN {
			return Err(P256Error::FailedToDeserializeEnvelope);
		}

		let sender_public =
			PublicKey::from_sec1_bytes(&ephemeral_sender_public)
				.map_err(|_| P256Error::FailedToDeserializePublicKey)?;

		let ct = Ciphertext::<MlKem768>::try_from(&ml_kem_ciphertext[..])
			.map_err(|_| P256Error::FailedToDeserializeEnvelope)?;
		let pq_shared = Zeroizing::new(self.ml_kem.decapsulate(&ct).to_vec());

		let receiver_public = self.p256.public_key();
		let cipher = create_hybrid_cipher(
			&self.p256,
			&sender_public,
			&ephemeral_sender_public,
			&receiver_public,
			&pq_shared,
		)?;

		let aad = hybrid_aad(
			&ephemeral_sender_public,
			&receiver_public,
			&ml_kem_ciphertext,
		);
		cipher
			.decrypt(
				&Nonce::from(nonce),
				Payload { msg: &encrypted_message, aad: &aad },
			)
			.map_err(|_| P256Error::AesGcm256DecryptError)
	}
}

impl HybridPublic {
	/// Encrypt `message` to this public key.
	///
	/// # Errors
	///
	/// Returns [`P256Error`] if encryption or serialization fails.
	pub fn encrypt(&self, message: &[u8]) -> Result<Vec<u8>, P256Error> {
		let ephemeral_private = SecretKey::generate();
		let ephemeral_public: [u8; PUB_KEY_LEN_UNCOMPRESSED as usize] =
			ephemeral_private.public_key().to_uncompressed_point().into();

		let (ct, pq_shared) = self.ml_kem.encapsulate();
		let pq_shared = Zeroizing::new(pq_shared.to_vec());
		let ml_kem_ciphertext = ct.to_vec();

		let cipher = create_hybrid_cipher(
			&ephemeral_private,
			&self.p256,
			&ephemeral_public,
			&self.p256,
			&pq_shared,
		)?;

		let nonce_bytes = *bytes_os_rng::<NONCE_LEN>();

		let aad = hybrid_aad(&ephemeral_public, &self.p256, &ml_kem_ciphertext);
		let encrypted_message = cipher
			.encrypt(
				&Nonce::from(nonce_bytes),
				Payload { msg: message, aad: &aad },
			)
			.map_err(|_| P256Error::AesGcm256EncryptError)?;

		let envelope = HybridEnvelope {
			nonce: nonce_bytes,
			ephemeral_sender_public: ephemeral_public,
			ml_kem_ciphertext,
			encrypted_message,
		};
		borsh::to_vec(&envelope)
			.map_err(|_| P256Error::FailedToSerializeEnvelope)
	}
}

/// Derive the AES-256-GCM cipher from both shared secrets.
fn create_hybrid_cipher(
	ecdh_private: &SecretKey,
	ecdh_peer: &PublicKey,
	sender_public_bytes: &[u8],
	receiver_public: &PublicKey,
	pq_shared: &[u8],
) -> Result<Aes256Gcm, P256Error> {
	let ecdh_shared = Zeroizing::new(
		diffie_hellman(ecdh_private.to_nonzero_scalar(), ecdh_peer.as_affine())
			.raw_secret_bytes()
			.to_vec(),
	);
	let receiver_bytes = receiver_public.to_sec1_point(false);

	// sender_public || receiver_public || ecdh_ss || pq_ss
	let mut pre_image = Zeroizing::new(Vec::with_capacity(
		sender_public_bytes.len()
			+ receiver_bytes.as_bytes().len()
			+ ecdh_shared.len()
			+ pq_shared.len(),
	));
	pre_image.extend_from_slice(sender_public_bytes);
	pre_image.extend_from_slice(receiver_bytes.as_bytes());
	pre_image.extend_from_slice(&ecdh_shared);
	pre_image.extend_from_slice(pq_shared);

	let mut mac = <HmacSha512 as KeyInit>::new_from_slice(&pre_image[..])
		.expect("hmac can take a key of any size");
	mac.update(QOS_HYBRID_HMAC_MESSAGE);
	let mut shared_key = mac.finalize().into_bytes();

	let cipher = Aes256Gcm::new_from_slice(&shared_key[..AES256_KEY_LEN])
		.map_err(|_| P256Error::FailedToCreateAes256GcmCipher);
	shared_key.zeroize();
	cipher
}

/// AAD binding both public keys and the ML-KEM ciphertext.
///
/// Follows the field-then-length ordering of
/// `crate::encrypt::create_additional_associated_data` for consistency, and
/// appends the ML-KEM ciphertext so it cannot be substituted.
fn hybrid_aad(
	sender_public: &[u8],
	receiver_public: &PublicKey,
	ml_kem_ciphertext: &[u8],
) -> Vec<u8> {
	let receiver_bytes = receiver_public.to_sec1_point(false);
	let mut aad = Vec::new();
	aad.extend_from_slice(sender_public);
	aad.extend_from_slice(&(sender_public.len() as u64).to_le_bytes());
	aad.extend_from_slice(receiver_bytes.as_bytes());
	aad.extend_from_slice(
		&(receiver_bytes.as_bytes().len() as u64).to_le_bytes(),
	);
	aad.extend_from_slice(ml_kem_ciphertext);
	aad.extend_from_slice(&(ml_kem_ciphertext.len() as u64).to_le_bytes());
	aad
}

#[cfg(test)]
mod test {
	use super::*;
	use crate::P256Pair;

	const MESSAGE: &[u8] =
		b"a quorum key share that must stay secret for years";

	#[test]
	fn round_trip() {
		let pair = HybridPair::generate();
		let envelope = pair.public_key().encrypt(MESSAGE).unwrap();
		assert_eq!(pair.decrypt(&envelope).unwrap(), MESSAGE);
	}

	#[test]
	fn each_envelope_is_distinct() {
		let pair = HybridPair::generate();
		let public = pair.public_key();
		let a = public.encrypt(MESSAGE).unwrap();
		let b = public.encrypt(MESSAGE).unwrap();
		// Fresh ephemeral key, fresh encapsulation and fresh nonce each time.
		assert_ne!(a, b);
		assert_eq!(pair.decrypt(&a).unwrap(), MESSAGE);
		assert_eq!(pair.decrypt(&b).unwrap(), MESSAGE);
	}

	#[test]
	fn wrong_recipient_cannot_decrypt() {
		let alice = HybridPair::generate();
		let bob = HybridPair::generate();
		let envelope = alice.public_key().encrypt(MESSAGE).unwrap();
		assert!(bob.decrypt(&envelope).is_err());
	}

	#[test]
	fn tampered_ciphertext_is_rejected() {
		let pair = HybridPair::generate();
		let envelope = pair.public_key().encrypt(MESSAGE).unwrap();
		let mut tampered = envelope.clone();
		let last = tampered.len() - 1;
		tampered[last] ^= 0xff;
		assert!(pair.decrypt(&tampered).is_err());
	}

	/// The ML-KEM ciphertext is bound into the AAD, so swapping it out must
	/// fail even when the replacement is a valid encapsulation to the same key.
	#[test]
	fn substituted_ml_kem_ciphertext_is_rejected() {
		let pair = HybridPair::generate();
		let public = pair.public_key();
		let envelope = public.encrypt(MESSAGE).unwrap();

		let mut parsed = HybridEnvelope::try_from_slice(&envelope).unwrap();
		let (other_ct, _) = public.ml_kem.encapsulate();
		let other_ct = other_ct.to_vec();
		assert_ne!(parsed.ml_kem_ciphertext, other_ct);
		parsed.ml_kem_ciphertext = other_ct;

		let reserialized = borsh::to_vec(&parsed).unwrap();
		assert!(pair.decrypt(&reserialized).is_err());
	}

	/// Flipping a bit inside the ML-KEM ciphertext must fail. ML-KEM is
	/// IND-CCA2 and returns a *different* shared secret rather than an error
	/// for a malformed ciphertext, so the AEAD is what catches this.
	#[test]
	fn mutated_ml_kem_ciphertext_is_rejected() {
		let pair = HybridPair::generate();
		let envelope = pair.public_key().encrypt(MESSAGE).unwrap();
		let mut parsed = HybridEnvelope::try_from_slice(&envelope).unwrap();
		parsed.ml_kem_ciphertext[17] ^= 0x01;
		let reserialized = borsh::to_vec(&parsed).unwrap();
		assert!(pair.decrypt(&reserialized).is_err());
	}

	#[test]
	fn wrong_length_ml_kem_ciphertext_is_rejected() {
		let pair = HybridPair::generate();
		let envelope = pair.public_key().encrypt(MESSAGE).unwrap();
		let mut parsed = HybridEnvelope::try_from_slice(&envelope).unwrap();
		parsed.ml_kem_ciphertext.truncate(ML_KEM_768_CIPHERTEXT_LEN - 1);
		let reserialized = borsh::to_vec(&parsed).unwrap();
		assert!(pair.decrypt(&reserialized).is_err());
	}

	#[test]
	fn ml_kem_ciphertext_has_the_fips_203_length() {
		let pair = HybridPair::generate();
		let envelope = pair.public_key().encrypt(MESSAGE).unwrap();
		let parsed = HybridEnvelope::try_from_slice(&envelope).unwrap();
		assert_eq!(parsed.ml_kem_ciphertext.len(), ML_KEM_768_CIPHERTEXT_LEN);
	}

	/// A real legacy envelope must be recognized as legacy, and a hybrid one
	/// must not be.
	#[test]
	fn legacy_detection_discriminates() {
		let legacy_pair = P256Pair::generate().unwrap();
		for message_len in [0usize, 1, 32, 1024] {
			let message = vec![7u8; message_len];
			let legacy = legacy_pair.public_key().encrypt(&message).unwrap();
			assert!(
				looks_like_legacy_envelope(&legacy),
				"legacy envelope with a {message_len}-byte message was not recognized"
			);
		}

		let hybrid_pair = HybridPair::generate();
		for message_len in [0usize, 1, 32, 1024] {
			let hybrid = hybrid_pair
				.public_key()
				.encrypt(&vec![7u8; message_len])
				.unwrap();
			assert!(
				!looks_like_legacy_envelope(&hybrid),
				"hybrid envelope with a {message_len}-byte message was mistaken for legacy"
			);
		}
	}

	#[test]
	fn legacy_detection_rejects_junk() {
		assert!(!looks_like_legacy_envelope(&[]));
		assert!(!looks_like_legacy_envelope(&[0u8; 80]));
		// Right length, wrong SEC1 tag.
		let mut not_sec1 = vec![0u8; LEGACY_ENVELOPE_OVERHEAD];
		not_sec1[LEGACY_SEC1_TAG_OFFSET] = 0x03;
		assert!(!looks_like_legacy_envelope(&not_sec1));
	}

	/// A hybrid envelope must not decrypt through the legacy path, and vice
	/// versa — the two constructions use different domain separation.
	#[test]
	fn constructions_do_not_cross_decrypt() {
		let legacy_pair = P256Pair::generate().unwrap();
		let legacy = legacy_pair.public_key().encrypt(MESSAGE).unwrap();
		let hybrid_pair = HybridPair::generate();
		let hybrid = hybrid_pair.public_key().encrypt(MESSAGE).unwrap();

		assert!(hybrid_pair.decrypt(&legacy).is_err());
		assert!(legacy_pair.decrypt(&hybrid).is_err());
	}

	/// Records the size cost, which is the whole objection to doing this.
	#[test]
	fn size_overhead_is_what_we_claim() {
		let legacy_pair = P256Pair::generate().unwrap();
		let hybrid_pair = HybridPair::generate();
		let message = [0u8; 32]; // a 32-byte master seed

		let legacy = legacy_pair.public_key().encrypt(&message).unwrap();
		let hybrid = hybrid_pair.public_key().encrypt(&message).unwrap();

		// 1088-byte ML-KEM ciphertext plus its 4-byte borsh length prefix.
		assert_eq!(hybrid.len() - legacy.len(), ML_KEM_768_CIPHERTEXT_LEN + 4);
		println!(
			"32-byte payload: legacy {} bytes, hybrid {} bytes (+{})",
			legacy.len(),
			hybrid.len(),
			hybrid.len() - legacy.len()
		);
	}
}

#[cfg(test)]
mod param_sizes {
	/// Records ML-KEM parameter-set sizes against the Nitro attestation
	/// document's 1024-byte `public_key` limit
	/// (`qos_nsm::nitro::syntactic_validation::MAX_PUB_KEY_LEN`).
	#[test]
	fn print_sizes() {
		use ml_kem::{
			MlKem512, MlKem768, MlKem1024,
			kem::{Encapsulate, Kem, KeyExport},
		};
		macro_rules! show {
			($t:ty, $n:expr) => {{
				let (dk, ek) = <$t>::generate_keypair();
				let (ct, _) = ek.encapsulate();
				let ek_len = ek.to_bytes().len();
				println!(
					"{:<12} ek={:>5}  dk={:>5}  ct={:>5}   fits 1024-byte attestation pubkey: {}",
					$n,
					ek_len,
					dk.to_bytes().len(),
					ct.to_vec().len(),
					if ek_len <= 1024 { "YES" } else { "NO" }
				);
			}};
		}
		show!(MlKem512, "ML-KEM-512");
		show!(MlKem768, "ML-KEM-768");
		show!(MlKem1024, "ML-KEM-1024");
	}
}
