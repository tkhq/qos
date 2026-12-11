//! Role-typed key ids. Each field takes the id type of its
//! role, so an id of the wrong suite fails when it is parsed.

use crate::{
	CoseKey, Error, KeyId, alg::Suite, hpke::DecapsulationKey,
	ml_dsa::SigningKey,
};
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

	/// The key id record in deterministic CBOR.
	fn to_cbor(&self) -> Vec<u8> {
		self.key_id().to_cbor()
	}

	/// Parse a key id record of this type's suite.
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
	($(#[$doc:meta])* $name:ident, $($suite:path)|+) => {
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
				if !matches!(id.suite(), $($suite)|+) {
					return Err(Error::KeyId);
				}
				Ok(Self(id))
			}
		}
	};
}

typed_key_id!(
	/// The id of the quorum key, as in `namespace.quorumKeyId`: `ml-dsa-87`,
	/// or `p256` for a manifest that keeps a legacy P-256 quorum key.
	QuorumKeyId,
	Suite::MlDsa87 | Suite::P256Legacy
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
	/// The id of a one-time encryption target key: `ml-kem-1024-p384`.
	KemKeyId,
	Suite::MlKem1024P384Hpke
);
typed_key_id!(
	/// The id of a legacy `qos_p256` public key: `p256`.
	P256KeyId,
	Suite::P256Legacy
);

pub(crate) trait MlDsa87KeyId: TypedKeyId {
	fn public(key: &SigningKey) -> (CoseKey, Self);
}

macro_rules! ml_dsa_87_key_id {
	($($name:ident),*) => {
		$(impl MlDsa87KeyId for $name {
			fn public(key: &SigningKey) -> (CoseKey, Self) {
				let public = key.public_key();
				let id = public.key_id();
				(public, Self(id))
			}
		})*
	};
}

ml_dsa_87_key_id!(QuorumKeyId, EphemeralKeyId);
#[cfg(feature = "client")]
ml_dsa_87_key_id!(OperatorKeyId);

impl KemKeyId {
	pub(crate) fn public(key: &DecapsulationKey) -> (CoseKey, Self) {
		let public = key.public_key();
		let id = public.key_id();
		(public, Self(id))
	}
}

impl P256KeyId {
	/// The id of a legacy `qos_p256` public key: SHA-256 of its 130-byte
	/// encoding.
	#[must_use]
	pub fn from_public_key(key: &qos_p256::P256Public) -> Self {
		Self(KeyId::p256(&key.to_bytes()))
	}
}
