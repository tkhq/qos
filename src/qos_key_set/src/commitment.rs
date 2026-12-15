//! Deterministic CBOR for a pair of ephemeral key ids.

use crate::{
	EphemeralKeyId, Error, KeyId, ObjectType, TypedKeyId,
	cbor::{self, Value},
	legacy::P256KeyId,
};

/// The legacy P-256 and signing key IDs for a v2 Nitro commitment.
///
/// Committing to both keys lets apps keep signing app proofs with P-256
/// while they migrate to post-quantum signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralKeyIds {
	p256: P256KeyId,
	auth: EphemeralKeyId,
}

impl EphemeralKeyIds {
	/// Pair a legacy P-256 id with an ephemeral signing key id.
	#[must_use]
	pub fn new(p256: P256KeyId, auth: EphemeralKeyId) -> Self {
		Self { p256, auth }
	}

	/// Parse an ephemeral key ids record.
	///
	/// # Errors
	///
	/// Returns an error if the record is malformed or the key IDs do not match
	/// their expected roles.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		let value = cbor::decode(bytes)?;
		let [ids] = value.as_record(ObjectType::EphemeralKeyIds)?;
		let Value::Array(ids) = ids else { return Err(Error::Schema) };
		let [p256, auth] = ids.as_slice() else { return Err(Error::KeyId) };
		Ok(Self {
			p256: KeyId::from_record(p256)?.try_into()?,
			auth: KeyId::from_record(auth)?.try_into()?,
		})
	}

	/// The record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		let ids =
			vec![self.p256.key_id().record(), self.auth.key_id().record()];
		Value::record(ObjectType::EphemeralKeyIds, [Value::Array(ids)]).encode()
	}

	/// The P-256 ephemeral key id.
	#[must_use]
	pub fn p256(&self) -> &P256KeyId {
		&self.p256
	}

	/// The ephemeral auth key id.
	#[must_use]
	pub fn auth(&self) -> &EphemeralKeyId {
		&self.auth
	}
}
