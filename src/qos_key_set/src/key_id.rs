//! Role-typed key ids. Each field takes the id type of its
//! role, so an id of the wrong suite fails when it is parsed.

use crate::{Error, KeyId, alg::Suite};
use std::{fmt, str::FromStr};

/// A key id whose suite is fixed by its type.
pub trait TypedKeyId:
	sealed::Sealed
	+ fmt::Display
	+ FromStr<Err = Error>
	+ TryFrom<KeyId, Error = Error>
	+ Copy
	+ Eq
{
	/// The untyped key id.
	fn key_id(&self) -> &KeyId;
}

mod sealed {
	pub trait Sealed {}
}

macro_rules! typed_key_id {
	($(#[$doc:meta])* $name:ident, $suite:expr) => {
		$(#[$doc])*
		#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
		pub struct $name(KeyId);

		impl sealed::Sealed for $name {}

		impl TypedKeyId for $name {
			fn key_id(&self) -> &KeyId {
				&self.0
			}
		}

		impl fmt::Display for $name {
			fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
				self.0.fmt(f)
			}
		}

		impl FromStr for $name {
			type Err = Error;

			fn from_str(text: &str) -> Result<Self, Error> {
				text.parse::<KeyId>()?.try_into()
			}
		}

		impl TryFrom<KeyId> for $name {
			type Error = Error;

			fn try_from(id: KeyId) -> Result<Self, Error> {
				if id.suite() != $suite {
					return Err(Error::KeyId);
				}
				Ok(Self(id))
			}
		}
	};
}

typed_key_id!(
	/// The id of the quorum key, as in `namespace.quorum_key`: `ml-dsa-87`.
	QuorumKeyId,
	Suite::MlDsa87
);
typed_key_id!(
	/// The id of an operator auth key, as in a manifest-set member: `ml-dsa-87`.
	OperatorKeyId,
	Suite::MlDsa87
);
typed_key_id!(
	/// The id of an ephemeral auth key, as in an attestation document:
	/// `ml-dsa-87`.
	EphemeralKeyId,
	Suite::MlDsa87
);
typed_key_id!(
	/// The id of a one-time encryption target key: `ml-kem-1024`.
	KemKeyId,
	Suite::MlKem1024Hpke
);
typed_key_id!(
	/// The id of a legacy `qos_p256` public key: `p256`.
	P256KeyId,
	Suite::P256Legacy
);

impl P256KeyId {
	pub(crate) fn from_encoding(encoding: &[u8]) -> Self {
		Self(KeyId::p256(encoding))
	}
}
