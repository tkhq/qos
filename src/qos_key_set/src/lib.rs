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
mod cbor;
mod commitment;
pub mod context;
mod cose_key;
#[cfg(feature = "test-vectors")]
pub mod derive;
#[cfg(not(feature = "test-vectors"))]
mod derive;
mod envelope;
#[cfg(feature = "test-vectors")]
pub mod hpke;
#[cfg(not(feature = "test-vectors"))]
mod hpke;
mod key_id;
mod key_table;
mod keys;
pub mod legacy;
#[cfg(feature = "test-vectors")]
pub mod ml_dsa;
#[cfg(not(feature = "test-vectors"))]
mod ml_dsa;
mod object;
pub mod role;
pub mod seed;
mod signature;

/// Decode `bytes` with the strict CBOR decoder and encode the result again.
/// For the fuzz targets only.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
#[must_use]
pub fn cbor_reencode(bytes: &[u8]) -> Option<Vec<u8>> {
	cbor::decode(bytes).ok().map(|value| value.encode())
}

pub use commitment::EphemeralKeyIds;
pub use cose_key::{CoseKey, KeyId};
pub use envelope::Envelope;
pub use key_id::{
	EphemeralKeyId, KemKeyId, OperatorKeyId, QuorumKeyId, TypedKeyId,
};
pub use key_table::KeyTable;
#[cfg(feature = "client")]
pub use keys::OperatorKeys;
pub use keys::{
	EncryptionKey, EphemeralKeys, OneTimeKey, QuorumKeys, SignedTarget,
	VerifyingKey, attested_ephemeral, encrypt_to_attested_target, operator_key,
	quorum_key,
};
pub use object::ObjectType;
pub use signature::Signature;

/// Errors from parsing and from cryptographic operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
	/// Text is not canonical unpadded base64url.
	#[error("value is not canonical unpadded base64url")]
	Base64Url,
	/// A `COSE_Key` has a parameter other than `kty`, `alg` and `pub`, another
	/// `kty`, an unknown `alg`, or a wrong key length.
	#[error(
		"public key is not an AKP COSE_Key with only kty, alg and pub, a known alg and its key length"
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
	/// A key table is malformed, or does not hold exactly the manifest's keys.
	#[error(
		"key table is not a sorted array of typed entries for exactly the manifest's key ids"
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
	/// An envelope has another `alg` or a member of the wrong length.
	#[error(
		"envelope has another alg, a kid that is not 32 bytes, an enc that is not 1568 bytes or a ciphertext shorter than 16 bytes"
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
	/// The cryptographic library failed, as when the operating system random
	/// generator fails.
	#[error("cryptographic library call failed")]
	Crypto,
	/// Input is not one data item of strict deterministic CBOR.
	#[error(
		"input is not one data item of deterministic CBOR without floats, indefinite lengths or nesting deeper than 16"
	)]
	Cbor,
	/// A CBOR value does not have the labels and value types of its object.
	#[error("CBOR object does not have exactly the labels of its type")]
	Schema,
	/// A CBOR object has a type value this release does not support.
	#[error("CBOR object type {0} is not supported")]
	UnknownType(u64),
}
