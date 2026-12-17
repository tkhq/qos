use crate::{
	Error, ObjectType,
	alg::{KeyUse, Suite},
	cbor::{self, Value},
	cose_key::cose_key_map,
};
use qos_crypto::{hpke, ml_dsa};
use qos_hex::base64url;
use qos_p256::P256Public;
use sha2::{Digest, Sha256};
use std::{
	fmt::{self, Display, Formatter},
	str::FromStr,
};

/// A QOS identity that pins a public key and its algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId {
	suite: Suite,
	digest: [u8; 32],
}

impl KeyId {
	pub(crate) fn from_parts(suite: Suite, public_key: &[u8]) -> Self {
		let cose_key = cose_key_map(suite, Value::Bytes(public_key));
		Self { suite, digest: Sha256::digest(cose_key.encode()).into() }
	}

	/// The suite the id names.
	#[must_use]
	pub fn suite(&self) -> Suite {
		self.suite
	}

	/// The SHA-256 digest the id pins.
	#[must_use]
	pub fn digest(&self) -> &[u8; 32] {
		&self.digest
	}

	/// The key ID record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		Value::record(
			self.suite.key_id_type(),
			[Value::int(self.suite.alg()), Value::Bytes(&self.digest)],
		)
		.encode()
	}

	/// Parse a key ID record.
	///
	/// # Errors
	///
	/// Returns an error if the key ID record is malformed or uses an
	/// unsupported suite.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		let record = cbor::decode(bytes)?;
		let (ty, entries) = record.type_and_entries()?;
		if !matches!(
			ty,
			ObjectType::ThumbprintKeyId | ObjectType::P256LegacyKeyId
		) {
			return Err(Error::KeyId);
		}
		let [alg, digest] = Value::values(entries, 1..).ok_or(Error::Schema)?;
		let suite =
			alg.as_int().and_then(Suite::from_alg).ok_or(Error::KeyId)?;
		if suite.key_id_type() != ty {
			return Err(Error::KeyId);
		}
		let digest = digest.as_byte_array().ok_or(Error::KeyId)?;
		Ok(Self { suite, digest })
	}

	/// The text form, as `ml-dsa-87:ZpCJ…`.
	#[must_use]
	pub fn to_text(&self) -> String {
		self.to_string()
	}

	/// Parse the text form.
	///
	/// # Errors
	///
	/// Returns an error if the key ID is malformed or names an unsupported
	/// suite.
	pub fn from_text(text: &str) -> Result<Self, Error> {
		let (name, digest) = text.split_once(':').ok_or(Error::KeyId)?;
		let suite = Suite::from_text_name(name).ok_or(Error::KeyId)?;
		let digest =
			base64url::decode_array(digest).map_err(|_| Error::KeyId)?;
		Ok(Self { suite, digest })
	}
}

impl Display for KeyId {
	fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
		write!(
			f,
			"{}:{}",
			self.suite.text_name(),
			base64url::encode(&self.digest)
		)
	}
}

impl FromStr for KeyId {
	type Err = Error;

	fn from_str(text: &str) -> Result<Self, Error> {
		Self::from_text(text)
	}
}

/// A key ID whose type restricts the allowed suites.
pub trait TypedKeyId:
	sealed::Sealed
	+ Display
	+ FromStr<Err = Error>
	+ TryFrom<KeyId, Error = Error>
	+ Copy
	+ Eq
{
	/// The untyped key ID.
	fn key_id(&self) -> &KeyId;

	/// The key ID record in deterministic CBOR.
	fn to_cbor(&self) -> Vec<u8> {
		self.key_id().to_cbor()
	}

	/// Parse a key ID record for this role.
	///
	/// # Errors
	///
	/// Returns an error if the key ID is malformed or its suite is unsupported
	/// for this role.
	fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		KeyId::from_cbor(bytes)?.try_into()
	}
}

mod sealed {
	use qos_crypto::ml_dsa;

	pub trait Sealed {}

	pub trait MlDsaKeyId {
		fn from_ml_dsa(key: &ml_dsa::VerifyingKey) -> Self;
	}

	/// A signing role that may use `qos/` domains. App keys are not one.
	pub trait QosSigningKeyId: super::SigningKeyId {}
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

		impl Display for $name {
			fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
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
	/// The quorum key ID, ML-DSA or legacy P-256.
	QuorumKeyId, QuorumSigning
);
typed_key_id!(
	/// The operator auth key ID of a manifest-set member.
	OperatorKeyId, OperatorSigning
);
typed_key_id!(
	/// The ephemeral auth key ID in an attestation document.
	EphemeralKeyId, EphemeralSigning
);
typed_key_id!(
	/// The encryption key ID of a one-time target.
	OneTimeTargetKeyId, OneTimeTargetEncryption
);
typed_key_id!(
	/// The id of a legacy `qos_p256` public key.
	P256KeyId, LegacyP256
);
typed_key_id!(
	/// The ML-DSA-87 signing key ID of an app.
	AppKeyId, AppSigning
);
typed_key_id!(
	/// The long-lived encryption key ID of an app.
	AppEncryptionKeyId, AppEncryption
);

/// A key ID for a QOS signing role.
pub trait SigningKeyId: TypedKeyId + sealed::MlDsaKeyId {}

macro_rules! signing_key_id {
	($($name:ident),*) => {$(
		impl SigningKeyId for $name {}

		impl sealed::MlDsaKeyId for $name {
			fn from_ml_dsa(key: &ml_dsa::VerifyingKey) -> Self {
				Self(KeyId::from_parts(Suite::MlDsa87, &key.to_bytes()))
			}
		}
	)*};
}

signing_key_id!(QuorumKeyId, OperatorKeyId, EphemeralKeyId, AppKeyId);

pub(crate) use sealed::QosSigningKeyId;

impl QosSigningKeyId for QuorumKeyId {}
impl QosSigningKeyId for OperatorKeyId {}
impl QosSigningKeyId for EphemeralKeyId {}

impl OneTimeTargetKeyId {
	pub(crate) fn from_hpke(key: &hpke::EncapsulationKey) -> Self {
		Self(KeyId::from_parts(Suite::MlKem1024P384Hpke, &key.to_bytes()))
	}
}

impl AppEncryptionKeyId {
	pub(crate) fn from_hpke(key: &hpke::EncapsulationKey) -> Self {
		Self(KeyId::from_parts(Suite::MlKem1024P384Hpke, &key.to_bytes()))
	}
}

impl P256KeyId {
	/// Compute the ID of a legacy `qos_p256` public key.
	#[must_use]
	pub fn from_public_key(key: &P256Public) -> Self {
		Self(KeyId {
			suite: Suite::P256Legacy,
			digest: Sha256::digest(key.to_bytes()).into(),
		})
	}
}
