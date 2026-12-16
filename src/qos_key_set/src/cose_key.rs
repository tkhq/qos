use crate::{
	Error, KeyId, ObjectType,
	alg::{CoseKeySuite, Suite},
	cbor::{self, Value},
};

const LABEL_KTY: i64 = 1;
const LABEL_ALG: i64 = 3;
const KTY_AKP: u64 = 7;
const LABEL_PUB: i64 = -1;

/// A public key encoded as a `COSE_Key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseKey {
	suite: CoseKeySuite,
	public_key: Vec<u8>,
}

impl CoseKey {
	pub(crate) fn new(suite: CoseKeySuite, public_key: Vec<u8>) -> Self {
		Self { suite, public_key }
	}

	/// Parse a key record and check that the key hashes to the id the caller
	/// already trusts.
	///
	/// # Errors
	///
	/// Returns an error if the record is malformed, the public key is invalid
	/// or unsupported, or its key ID does not match `pinned`.
	pub fn parse(record: &[u8], pinned: &KeyId) -> Result<Self, Error> {
		let key = Self::from_cbor(record)?;
		if key.key_id() != *pinned {
			return Err(Error::KeyId);
		}
		Ok(key)
	}

	/// Parse a public key without establishing trust in its identity.
	///
	/// # Errors
	///
	/// Rejects malformed records and invalid or unsupported keys.
	pub fn from_cbor(record: &[u8]) -> Result<Self, Error> {
		Self::from_record(&cbor::decode(record)?)
	}

	pub(crate) fn from_record(record: &Value<'_>) -> Result<Self, Error> {
		let [cose_key] = record.as_record(ObjectType::PublicKey)?;
		let [kty, alg, public_key] = cose_key
			.fields([LABEL_KTY, LABEL_ALG, LABEL_PUB])
			.ok_or(Error::PublicKey)?;
		let suite = alg
			.as_int()
			.and_then(CoseKeySuite::from_alg)
			.ok_or(Error::PublicKey)?;
		let public_key = public_key.as_bytes().ok_or(Error::PublicKey)?;
		if *kty != Value::Uint(KTY_AKP)
			|| !suite.is_valid_public_key(public_key)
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

	pub(crate) fn cose_key(&self) -> Value<'_> {
		Value::Map(vec![
			(Value::int(LABEL_KTY), Value::Uint(KTY_AKP)),
			(Value::int(LABEL_ALG), Value::int(self.suite().alg())),
			(Value::int(LABEL_PUB), Value::Bytes(&self.public_key)),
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
		KeyId::from_cose_key(self)
	}
}
