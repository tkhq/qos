//! The committed ephemeral key ids: the attestation document's `public_key`
//! on a v2 boot. `qos_nsm`'s `SetupV2` and
//! `LiveV2` manifest commitments hash these bytes into PCR16 and PCR17.

use crate::{
	EphemeralKeyId, Error, KeyId, ObjectType, TypedKeyId,
	cbor::{self, Value},
	legacy::P256KeyId,
};

/// The committed ephemeral key ids (type 15): the P-256 ephemeral key id,
/// then the ML-DSA-87 auth key id. It is the attestation document's
/// `public_key` on a v2 boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralKeyIds {
	p256: P256KeyId,
	auth: EphemeralKeyId,
}

impl EphemeralKeyIds {
	/// The ids of a boot's ephemeral keys.
	#[must_use]
	pub fn new(p256: P256KeyId, auth: EphemeralKeyId) -> Self {
		Self { p256, auth }
	}

	/// Parse an ephemeral key ids record.
	///
	/// # Errors
	///
	/// Returns [`Error::Cbor`] for input that is not strict deterministic
	/// CBOR, [`Error::Schema`] or [`Error::UnknownType`] for a map that is
	/// not an ephemeral key ids record, and [`Error::KeyId`] for a list that
	/// is not a P-256 key id followed by an ML-DSA-87 key id.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		let value = cbor::decode(bytes)?;
		let [ids] = value.as_record(ObjectType::EphemeralKeyIds)?;
		let Value::Array(ids) = ids else { return Err(Error::Schema) };
		let [p256, auth] = ids.as_slice() else { return Err(Error::KeyId) };
		Ok(Self {
			p256: KeyId::from_value(p256)?.try_into()?,
			auth: KeyId::from_value(auth)?.try_into()?,
		})
	}

	fn value(&self) -> Value<'_> {
		let ids = vec![self.p256.key_id().value(), self.auth.key_id().value()];
		Value::record(ObjectType::EphemeralKeyIds, [Value::Array(ids)])
	}

	/// The record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		self.value().encode()
	}

	/// The P-256 ephemeral key id.
	#[must_use]
	pub fn p256(&self) -> &KeyId {
		self.p256.key_id()
	}

	/// The ML-DSA-87 auth key id.
	#[must_use]
	pub fn auth(&self) -> &EphemeralKeyId {
		&self.auth
	}
}
