use crate::{
	Error, ObjectType,
	alg::{KeySuite, Suite},
	base64url,
	cbor::{self, Value},
	hpke::is_valid_encapsulation_key,
};
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};

const KTY_AKP: u64 = 7;

/// A public key: an AKP `COSE_Key` with exactly the parameters `kty`, `alg`
/// and `pub`, inside a key record (type 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseKey {
	suite: KeySuite,
	public_key: Vec<u8>,
}

impl CoseKey {
	pub(crate) fn new(suite: KeySuite, public_key: Vec<u8>) -> Self {
		Self { suite, public_key }
	}

	/// Parse a key record and check that the key hashes to the id the caller
	/// already trusts.
	///
	/// # Errors
	///
	/// Returns [`Error::Cbor`] for input that is not strict deterministic
	/// CBOR, [`Error::Schema`] or [`Error::UnknownType`] for a record that
	/// is not a key record, [`Error::PublicKey`] for a `COSE_Key` with another
	/// parameter, `kty` or `alg`, a wrong `pub` length or an ML-KEM-1024 key
	/// that fails the FIPS 203 check, and [`Error::KeyId`] if the key does
	/// not hash to `pinned`.
	pub fn parse(record: &[u8], pinned: &KeyId) -> Result<Self, Error> {
		let key = Self::from_cbor(record)?;
		if key.key_id() != *pinned {
			return Err(Error::KeyId);
		}
		Ok(key)
	}

	/// Parse a key record without a pinned id, as an operator reads their
	/// own `.pub` file to learn its id. Trust a key parsed this way only
	/// through an id that a trusted source pins.
	///
	/// # Errors
	///
	/// Returns the errors of [`Self::parse`] other than [`Error::KeyId`].
	pub fn from_cbor(record: &[u8]) -> Result<Self, Error> {
		Self::from_value(&cbor::decode(record)?)
	}

	pub(crate) fn from_value(record: &Value<'_>) -> Result<Self, Error> {
		let [cose_key] = record.as_record(ObjectType::PublicKey)?;
		let [kty, alg, public_key] =
			cose_key.fields([1, 3, -1]).ok_or(Error::PublicKey)?;
		let suite = alg
			.as_int()
			.and_then(KeySuite::from_alg)
			.ok_or(Error::PublicKey)?;
		let public_key = public_key.as_bytes().ok_or(Error::PublicKey)?;
		if *kty != Value::Uint(KTY_AKP)
			|| public_key.len() != suite.public_key_len()
			|| (suite == KeySuite::MlKem1024Hpke
				&& !is_valid_encapsulation_key(public_key))
		{
			return Err(Error::PublicKey);
		}
		Ok(Self::new(suite, public_key.to_vec()))
	}

	/// The algorithm suite of the key.
	#[must_use]
	pub fn suite(&self) -> Suite {
		self.suite.into()
	}

	/// The raw public key bytes.
	#[must_use]
	pub fn public_key(&self) -> &[u8] {
		&self.public_key
	}

	fn cose_key(&self) -> Value<'_> {
		Value::Map(vec![
			(Value::Uint(1), Value::Uint(KTY_AKP)),
			(Value::Uint(3), Value::int(self.suite().alg())),
			(Value::int(-1), Value::Bytes(&self.public_key)),
		])
	}

	pub(crate) fn record(&self) -> Value<'_> {
		Value::record(ObjectType::PublicKey, [self.cose_key()])
	}

	/// The key record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		self.record().encode()
	}

	/// The key id: the suite and the RFC 9679 COSE key thumbprint, the
	/// SHA-256 of the `COSE_Key`'s deterministic CBOR.
	#[must_use]
	pub fn key_id(&self) -> KeyId {
		KeyId {
			suite: self.suite(),
			digest: Sha256::digest(self.cose_key().encode()).into(),
		}
	}
}

/// A key id: a suite and a 32-byte digest. Its binary form is a key id
/// record (type 2 for a COSE key thumbprint, type 3 for a legacy P-256 key)
/// and its text form is the suite name, a colon and the base64url digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId {
	suite: Suite,
	digest: [u8; 32],
}

impl KeyId {
	pub(crate) fn p256(encoding: &[u8]) -> Self {
		Self {
			suite: Suite::P256Legacy,
			digest: Sha256::digest(encoding).into(),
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

	pub(crate) fn value(&self) -> Value<'_> {
		Value::record(
			self.suite.key_id_type(),
			[Value::int(self.suite.alg()), Value::Bytes(&self.digest)],
		)
	}

	pub(crate) fn from_value(value: &Value<'_>) -> Result<Self, Error> {
		let ty = value.object_type()?;
		if !matches!(
			ty,
			ObjectType::ThumbprintKeyId | ObjectType::P256LegacyKeyId
		) {
			return Err(Error::KeyId);
		}
		let [alg, digest] = value.as_record(ty)?;
		let suite =
			alg.as_int().and_then(Suite::from_alg).ok_or(Error::KeyId)?;
		if suite.key_id_type() != ty {
			return Err(Error::KeyId);
		}
		let digest = digest.as_byte_array().ok_or(Error::KeyId)?;
		Ok(Self { suite, digest })
	}

	/// The key id record in deterministic CBOR: 41 bytes for ML-DSA-87, 44
	/// for ML-KEM-1024 HPKE and legacy P-256.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		self.value().encode()
	}

	/// Parse a key id record.
	///
	/// # Errors
	///
	/// Returns [`Error::Cbor`] for input that is not strict deterministic
	/// CBOR, [`Error::Schema`] or [`Error::UnknownType`] for a map that is
	/// not a key id record, and [`Error::KeyId`] for a type and `alg` pair
	/// that is not registered or a digest that is not 32 bytes.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		Self::from_value(&cbor::decode(bytes)?)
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

	/// The digest as base64url: the `id` of a JSON key id node, and the text
	/// a key table is sorted by.
	#[must_use]
	pub fn digest_text(&self) -> String {
		base64url::encode(&self.digest)
	}

	/// Parse the text form.
	///
	/// # Errors
	///
	/// Returns [`Error::KeyId`] for an unknown suite name or a digest that is
	/// not 32 bytes of canonical base64url.
	pub fn from_text(text: &str) -> Result<Self, Error> {
		let (name, digest) = text.split_once(':').ok_or(Error::KeyId)?;
		let suite = Suite::from_text_name(name).ok_or(Error::KeyId)?;
		Self::from_digest_text(suite, digest)
	}

	/// The key id of `suite` whose digest is the base64url `digest`.
	pub(crate) fn from_digest_text(
		suite: Suite,
		digest: &str,
	) -> Result<Self, Error> {
		let digest = base64url::decode(digest)
			.map_err(|_| Error::KeyId)?
			.try_into()
			.map_err(|_| Error::KeyId)?;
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
