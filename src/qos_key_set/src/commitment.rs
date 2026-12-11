//! The v2 PCR commitment: the manifest hash and the committed ephemeral key
//! ids, for boots where a transport uses ML-KEM-1024.

use crate::{
	EphemeralKeyId, Error, KeyId, ObjectType, TypedKeyId,
	cbor::{self, Value},
	legacy::P256KeyId,
};
use sha2::{Digest, Sha384};

/// The committed ephemeral key ids (type 15): the P-256 ephemeral key id,
/// then the ML-DSA-87 auth key id when a transport needs it. It is the
/// attestation document's `public_key` on a v2 boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralKeyIds {
	p256: P256KeyId,
	auth: Option<EphemeralKeyId>,
}

impl EphemeralKeyIds {
	/// The ids of a boot's ephemeral keys.
	#[must_use]
	pub fn new(p256: P256KeyId, auth: Option<EphemeralKeyId>) -> Self {
		Self { p256, auth }
	}

	/// Parse an ephemeral key ids record.
	///
	/// # Errors
	///
	/// Returns [`Error::Cbor`] for input that is not strict deterministic
	/// CBOR, [`Error::Schema`] or [`Error::UnknownType`] for a map that is
	/// not an ephemeral key ids record, and [`Error::KeyId`] for a list that
	/// is not a P-256 key id optionally followed by an ML-DSA-87 key id.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		let value = cbor::decode(bytes)?;
		let [ids] = value.typed(ObjectType::EphemeralKeyIds)?;
		let Value::Array(ids) = ids else { return Err(Error::Schema) };
		let (p256, auth) = match ids.as_slice() {
			[p256] => (p256, None),
			[p256, auth] => (p256, Some(auth)),
			_ => return Err(Error::KeyId),
		};
		Ok(Self {
			p256: KeyId::from_value(p256)?.try_into()?,
			auth: auth
				.map(|auth| KeyId::from_value(auth)?.try_into())
				.transpose()?,
		})
	}

	fn value(&self) -> Value<'_> {
		let mut ids = vec![self.p256.key_id().value()];
		ids.extend(self.auth.as_ref().map(|auth| auth.key_id().value()));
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

	/// The ML-DSA-87 auth key id, when a transport needs it.
	#[must_use]
	pub fn auth(&self) -> Option<&EphemeralKeyId> {
		self.auth.as_ref()
	}
}

/// Which PCR a commitment is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitmentDomain {
	/// The setup keys, in PCR16.
	Setup,
	/// The live keys, in PCR17.
	Live,
}

impl CommitmentDomain {
	const fn label(self) -> &'static str {
		match self {
			Self::Setup => "qos-setup-manifest-pcr-commitment-v2",
			Self::Live => "qos-live-manifest-pcr-commitment-v2",
		}
	}
}

/// The v2 commitment: SHA-384 of the deterministic CBOR of the PCR commitment
/// record (type 14). The PCR holds `SHA-384(48 zero bytes ‖ commitment)`.
#[must_use]
pub fn pcr_commitment_v2(
	domain: CommitmentDomain,
	manifest_hash: &[u8; 32],
	ids: &EphemeralKeyIds,
) -> [u8; 48] {
	let input = Value::record(
		ObjectType::PcrCommitment,
		[Value::Text(domain.label()), Value::Bytes(manifest_hash), ids.value()],
	);
	Sha384::digest(input.encode()).into()
}
