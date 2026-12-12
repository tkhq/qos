//! The registry of typed CBOR objects: the value at label 0 of every map this
//! crate defines.

use crate::{
	Error,
	cbor::{Entry, Value},
};

/// The type of a CBOR object. A type value names one object across every
/// format and never changes meaning.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectType {
	/// Key record holding an AKP `COSE_Key`.
	PublicKey = 1,
	/// Key id: COSE key thumbprint.
	ThumbprintKeyId = 2,
	/// Key id: SHA-256 of a legacy 130-byte P-256 public key.
	P256LegacyKeyId = 3,
	/// Detached `COSE_Sign1`; `alg` in the protected header names the scheme.
	Signature = 5,
	/// Context label.
	Context = 6,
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
			6 => Self::Context,
			8 => Self::Envelope,
			9 => Self::EnvelopeInfo,
			10 => Self::Target,
			11 => Self::SignedTarget,
			15 => Self::EphemeralKeyIds,
			_ => return Err(Error::UnknownType(value)),
		})
	}
}

/// The record convention: a typed object is a CBOR map with its
/// [`ObjectType`] at label 0 and its members at labels 1 to N.
impl<'a> Value<'a> {
	/// A record of type `ty` holding `members` at labels 1 to N.
	pub(crate) fn record<const N: usize>(
		ty: ObjectType,
		members: [Self; N],
	) -> Self {
		let mut entries = Vec::with_capacity(N.saturating_add(1));
		entries.push((Self::Uint(0), Self::Uint(ty as u64)));
		entries.extend((1..).map(Self::Uint).zip(members));
		Self::Map(entries)
	}

	/// The members of a record of type `ty`, at labels 1 to N.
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

	/// The type at label 0 of a record.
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
