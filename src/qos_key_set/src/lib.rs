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
mod cose_key;
mod derive;
pub mod domain;
mod envelope;
mod hpke;
mod key_id;
mod keys;
pub mod legacy;
mod ml_dsa;
mod object;
pub mod seed;
mod signature;
#[cfg(test)]
mod tests;

/// Decode `bytes` with the strict CBOR decoder and encode the result again.
/// For the fuzz targets only.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
#[must_use]
pub fn cbor_reencode(bytes: &[u8]) -> Option<Vec<u8>> {
	cbor::decode(bytes).ok().map(|value| value.encode())
}

pub use commitment::EphemeralKeyIds;
pub use cose_key::CoseKey;
pub use envelope::Envelope;
pub use key_id::{
	EphemeralKeyId, KeyId, OneTimeTargetKeyId, OperatorKeyId, QuorumKeyId,
	SigningKeyId, TypedKeyId,
};
#[cfg(feature = "client")]
pub use keys::OperatorKeys;
pub use keys::{
	EphemeralKeys, OneTimeDecryptionKey, QuorumKeys, SignedTarget,
	VerifiedTarget, VerifyingKey,
};
pub(crate) use object::ObjectType;
pub use signature::Signature;

/// Parsing and cryptographic errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
	/// Invalid base64url encoding.
	#[error("value is not canonical unpadded base64url")]
	Base64Url,
	/// Invalid public key or COSE parameters.
	#[error("invalid public key or COSE_Key parameters")]
	PublicKey,
	/// Malformed or mismatched key ID.
	#[error("key id is malformed or does not match the key")]
	KeyId,
	/// Invalid seed file format.
	#[error("invalid seed file for this key role")]
	SeedFile,
	/// Seed file read failure.
	#[error("seed file cannot be read: {0}")]
	SeedFileRead(std::io::ErrorKind),
	/// Malformed or mismatched one-time target.
	#[error("one-time target is malformed or is for another domain or binding")]
	Target,
	/// Invalid or unsupported envelope.
	#[error(
		"envelope has an unsupported alg, a kid or enc of the wrong length, or a ciphertext shorter than the authentication tag"
	)]
	Envelope,
	/// Incompatible key suite.
	#[error("key suite does not fit the operation")]
	WrongSuite,
	/// Invalid signature.
	#[error("invalid signature record or signature verification failed")]
	Signature,
	/// Decryption failed.
	#[error("ciphertext does not open")]
	Decryption,
	/// Cryptographic backend failure.
	#[error("cryptographic library call failed")]
	Crypto,
	/// Invalid or noncanonical CBOR.
	#[error(
		"input is not one data item of deterministic CBOR without floats, indefinite lengths or nesting deeper than 16"
	)]
	Cbor,
	/// CBOR schema mismatch.
	#[error("CBOR object does not have exactly the labels of its type")]
	Schema,
	/// Unsupported CBOR object type.
	#[error("CBOR object type {0} is not supported")]
	UnknownType(u64),
}
