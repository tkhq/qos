use crate::{
	Error,
	cbor::{Entry, Value},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObjectType {
	PublicKey = 1,
	ThumbprintKeyId = 2,
	P256LegacyKeyId = 3,
	Signature = 4,
	Domain = 5,
	Envelope = 6,
	EnvelopeInfo = 7,
	Target = 8,
	SignedTarget = 9,
}

impl TryFrom<u64> for ObjectType {
	type Error = Error;

	fn try_from(value: u64) -> Result<Self, Error> {
		Ok(match value {
			1 => Self::PublicKey,
			2 => Self::ThumbprintKeyId,
			3 => Self::P256LegacyKeyId,
			4 => Self::Signature,
			5 => Self::Domain,
			6 => Self::Envelope,
			7 => Self::EnvelopeInfo,
			8 => Self::Target,
			9 => Self::SignedTarget,
			_ => return Err(Error::UnknownType(value)),
		})
	}
}

impl<'a> Value<'a> {
	pub(crate) fn record<const N: usize>(
		ty: ObjectType,
		members: [Self; N],
	) -> Self {
		let mut entries = Vec::with_capacity(N.saturating_add(1));
		entries.push((Self::Uint(0), Self::Uint(ty as u64)));
		entries.extend((1..).map(Self::Uint).zip(members));
		Self::Map(entries)
	}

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

	pub(crate) fn type_and_entries(
		&self,
	) -> Result<(ObjectType, &[Entry<'a>]), Error> {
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
