//! Typed CBOR records for QOS key sets.

use crate::{
	Error,
	cbor::{Entry, Value},
};

/// Stable wire identifiers for QOS key-set CBOR records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObjectType {
	/// Key record holding an AKP `COSE_Key`.
	PublicKey = 1,
	/// Key id: COSE key thumbprint.
	ThumbprintKeyId = 2,
	/// Key id: SHA-256 of a legacy 130-byte P-256 public key.
	P256LegacyKeyId = 3,
	/// Detached `COSE_Sign1`; `alg` in the protected header names the scheme.
	Signature = 5,
	/// Domain label.
	Domain = 6,
	/// HPKE base mode envelope; `alg` names the suite.
	Envelope = 8,
	/// HPKE `info` input of an envelope.
	EnvelopeInfo = 9,
	/// One-time encryption target.
	Target = 10,
	/// A target and its signature.
	SignedTarget = 11,
	/// Committed ephemeral key ids.
	EphemeralKeyIds = 15,
}

impl TryFrom<u64> for ObjectType {
	type Error = Error;

	fn try_from(value: u64) -> Result<Self, Error> {
		Ok(match value {
			1 => Self::PublicKey,
			2 => Self::ThumbprintKeyId,
			3 => Self::P256LegacyKeyId,
			5 => Self::Signature,
			6 => Self::Domain,
			8 => Self::Envelope,
			9 => Self::EnvelopeInfo,
			10 => Self::Target,
			11 => Self::SignedTarget,
			15 => Self::EphemeralKeyIds,
			_ => return Err(Error::UnknownType(value)),
		})
	}
}

impl<'a> Value<'a> {
	/// Build a typed record from its members.
	pub(crate) fn record<const N: usize>(
		ty: ObjectType,
		members: [Self; N],
	) -> Self {
		let mut entries = Vec::with_capacity(N.saturating_add(1));
		entries.push((Self::Uint(0), Self::Uint(ty as u64)));
		entries.extend((1..).map(Self::Uint).zip(members));
		Self::Map(entries)
	}

	/// Return the members after checking the record type and labels.
	pub(crate) fn as_record<const N: usize>(
		&self,
		ty: ObjectType,
	) -> Result<[&Self; N], Error> {
		let (found, rest) = self.type_and_entries()?;
		if found != ty {
			return Err(Error::Schema);
		}
		Self::values(rest, 1..).ok_or(Error::Schema)
	}

	/// Return the registered record type.
	pub(crate) fn object_type(&self) -> Result<ObjectType, Error> {
		self.type_and_entries().map(|(ty, _)| ty)
	}

	fn type_and_entries(&self) -> Result<(ObjectType, &[Entry<'a>]), Error> {
		match self {
			Self::Map(entries) => match entries.split_first() {
				Some(((Self::Uint(0), Self::Uint(ty)), rest)) => {
					Ok((ObjectType::try_from(*ty)?, rest))
				}
				_ => Err(Error::Schema),
			},
			_ => Err(Error::Schema),
		}
	}
}
