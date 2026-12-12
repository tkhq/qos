//! Role-typed key ids. Each field takes the id type of its
//! role, so an id of the wrong suite fails when it is parsed.

use crate::{Error, KeyId, alg::KeyUse};
use std::{fmt, str::FromStr};

/// A key id whose type restricts the allowed suites.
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

	/// The key id record in deterministic CBOR.
	fn to_cbor(&self) -> Vec<u8> {
		self.key_id().to_cbor()
	}

	/// Parse a key id record for this role.
	///
	/// # Errors
	///
	/// Returns the errors of [`KeyId::from_cbor`], and [`Error::KeyId`] for
	/// a suite this type does not take.
	fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		KeyId::from_cbor(bytes)?.try_into()
	}
}

mod sealed {
	pub trait Sealed {}
}

macro_rules! typed_key_id {
	($(#[$doc:meta])* $name:ident, $usage:ident) => {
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
				if !id.suite().supports(KeyUse::$usage) {
					return Err(Error::KeyId);
				}
				Ok(Self(id))
			}
		}
	};
}

typed_key_id!(
	/// The quorum signing key id or a legacy P-256 quorum key id.
	QuorumKeyId, QuorumSigning
);
typed_key_id!(
	/// The operator auth key id of a manifest-set member.
	OperatorKeyId, OperatorSigning
);
typed_key_id!(
	/// The ephemeral auth key id in an attestation document.
	EphemeralKeyId, EphemeralSigning
);
typed_key_id!(
	/// The encryption key id of a one-time target.
	KemKeyId, OneTimeTargetEncryption
);
typed_key_id!(
	/// The id of a legacy `qos_p256` public key.
	P256KeyId, LegacyP256
);

impl P256KeyId {
	/// The id of a legacy `qos_p256` public key: SHA-256 of its 130-byte
	/// encoding.
	#[must_use]
	pub fn from_public_key(key: &qos_p256::P256Public) -> Self {
		Self(KeyId::p256(&key.to_bytes()))
	}
}
