#![doc = include_str!("../SPEC.md")]
#![cfg_attr(
	not(test),
	deny(
		clippy::unwrap_used,
		clippy::expect_used,
		clippy::panic,
		clippy::unreachable,
		clippy::todo,
		clippy::unimplemented,
		clippy::indexing_slicing,
		clippy::arithmetic_side_effects
	)
)]

macro_rules! redacted_debug {
	($($name:ident),*) => {$(
		impl ::std::fmt::Debug for $name {
			fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
				f.write_str(concat!(stringify!($name), "(..)"))
			}
		}
	)*};
}

pub mod alg;
pub mod base64url;
pub mod context;
pub mod derive;
mod envelope;
pub mod hpke;
mod jwk;
mod key_id;
mod key_table;
mod keys;
pub mod legacy;
pub mod ml_dsa;
mod object;
pub mod role;
pub mod seed;
mod signature;

pub use envelope::Envelope;
pub use jwk::{Jwk, KeyId};
pub use key_id::{
	EphemeralKeyId, KemKeyId, OperatorKeyId, QuorumKeyId, TypedKeyId,
};
pub use key_table::KeyTable;
#[cfg(feature = "client")]
pub use keys::OperatorKeys;
pub use keys::{
	EncryptionKey, EphemeralKeys, OneTimeKey, QuorumKeys, SignedTarget,
	VerifyingKey, attested_ephemeral, encrypt_to_attested_target, operator_key,
	quorum_key, target_aad,
};
pub use signature::Signature;

/// Errors from parsing and from cryptographic operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
	/// Text is not canonical unpadded base64url.
	#[error("value is not canonical unpadded base64url")]
	Base64Url,
	/// A JWK is malformed, names an unknown `alg`, or has a wrong key length.
	#[error(
		"public key JWK is malformed, has an unknown alg or a wrong key length"
	)]
	PublicKey,
	/// A key id is malformed, or a key does not hash to the pinned id.
	#[error("key id is malformed or does not match the key")]
	KeyId,
	/// A seed file has the wrong prefix, case, length or trailing bytes.
	#[error(
		"seed file does not have the expected prefix and 64 lowercase hex characters"
	)]
	SeedFile,
	/// A quorum seed derives an out-of-range legacy P-256 scalar.
	#[error("quorum seed derives no valid legacy P-256 key")]
	LegacySeed,
	/// A seed file cannot be read.
	#[error("seed file cannot be read: {0}")]
	SeedFileRead(std::io::ErrorKind),
	/// A key table is not canonical or does not hold exactly the referenced keys.
	#[error(
		"key table is not a sorted canonical array of exactly the referenced keys"
	)]
	KeyTable,
	/// A one-time target names another context or binding.
	#[error(
		"one-time target is malformed or is for another context or binding"
	)]
	Target,
	/// An attestation document's `user_data` is not the approved manifest hash.
	#[error("attestation document user_data is not the approved manifest hash")]
	UserData,
	/// An envelope is malformed.
	#[error(
		"envelope does not have exactly the members alg, ciphertext, enc and kid"
	)]
	Envelope,
	/// A key has the wrong suite for the operation.
	#[error("key suite does not fit the operation")]
	WrongSuite,
	/// A signature does not verify.
	#[error("signature does not verify")]
	Signature,
	/// An HPKE ciphertext does not open.
	#[error("ciphertext does not open")]
	Decryption,
	/// An app context label is empty, has a character outside `a-z`, `0-9`,
	/// `.`, `/`, `-`, `_`, or starts with `qos/`.
	#[error(
		"app context label is empty, uses a character outside a-z 0-9 . / - _ or starts with qos/"
	)]
	AppLabel,
	/// The cryptographic library failed, as when the operating system random
	/// generator fails.
	#[error("cryptographic library call failed")]
	Crypto,
}
