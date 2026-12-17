//! Key ids and their role-specific wrappers.

use crate::{
	CoseKey, Error, ObjectType,
	alg::{KeyUse, Suite},
	cbor::{self, Value},
};
use qos_encoding::base64url;
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};

/// A QOS identity used to pin a public key and its algorithm.
///
/// For ML-DSA and hybrid HPKE, the digest covers the deterministic
/// `COSE_Key`. The raw key fingerprint from `qos_crypto` covers only the
/// public key bytes. Legacy P-256 IDs use that raw fingerprint.
/// Compare the complete ID when checking a pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId {
	suite: Suite,
	digest: [u8; 32],
}

impl KeyId {
	pub(crate) fn from_cose_key(key: &CoseKey) -> Self {
		Self {
			suite: key.suite(),
			digest: Sha256::digest(key.cose_key().encode()).into(),
		}
	}

	/// The suite the id names.
	#[must_use]
	pub fn suite(&self) -> Suite {
		self.suite
	}

	/// The digest, which a signature's protected header or an envelope
	/// carries as `kid`.
	#[must_use]
	pub fn digest(&self) -> &[u8; 32] {
		&self.digest
	}

	pub(crate) fn record(&self) -> Value<'_> {
		Value::record(
			self.suite.key_id_type(),
			[Value::int(self.suite.alg()), Value::Bytes(&self.digest)],
		)
	}

	pub(crate) fn from_record(record: &Value<'_>) -> Result<Self, Error> {
		let ty = record.object_type()?;
		if !matches!(
			ty,
			ObjectType::ThumbprintKeyId | ObjectType::P256LegacyKeyId
		) {
			return Err(Error::KeyId);
		}
		let [alg, digest] = record.as_record(ty)?;
		let suite =
			alg.as_int().and_then(Suite::from_alg).ok_or(Error::KeyId)?;
		if suite.key_id_type() != ty {
			return Err(Error::KeyId);
		}
		let digest = digest.as_byte_array().ok_or(Error::KeyId)?;
		Ok(Self { suite, digest })
	}

	/// The key id record in deterministic CBOR. Its length depends on the suite.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		self.record().encode()
	}

	/// Parse a key id record.
	///
	/// # Errors
	///
	/// Returns an error if the key ID record is malformed or uses an
	/// unsupported suite.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		Self::from_record(&cbor::decode(bytes)?)
	}

	/// The text form, as `ml-dsa-87:ZpCJ…`.
	#[must_use]
	pub fn to_text(&self) -> String {
		format!(
			"{}:{}",
			self.suite.text_name(),
			base64url::encode(&self.digest)
		)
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

impl fmt::Display for KeyId {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str(&self.to_text())
	}
}

impl FromStr for KeyId {
	type Err = Error;

	fn from_str(text: &str) -> Result<Self, Error> {
		Self::from_text(text)
	}
}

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
	/// Returns an error if the key ID is malformed or its suite is unsupported
	/// for this role.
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
	OneTimeTargetKeyId, OneTimeTargetEncryption
);
typed_key_id!(
	/// The id of a legacy `qos_p256` public key.
	P256KeyId, LegacyP256
);

/// A key ID for a QOS signing role.
pub trait SigningKeyId: TypedKeyId {}

impl SigningKeyId for QuorumKeyId {}
impl SigningKeyId for OperatorKeyId {}
impl SigningKeyId for EphemeralKeyId {}

impl P256KeyId {
	/// Compute the ID of a legacy `qos_p256` public key.
	#[must_use]
	pub fn from_public_key(key: &qos_p256::P256Public) -> Self {
		Self(KeyId {
			suite: Suite::P256Legacy,
			digest: Sha256::digest(key.to_bytes()).into(),
		})
	}
}
