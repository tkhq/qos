use crate::{
	Error, KeyId, ObjectType,
	alg::Suite,
	cbor::{self, Value},
};
use qos_crypto::{hpke, ml_dsa};

const LABEL_KTY: i64 = 1;
const LABEL_ALG: i64 = 3;
const KTY_AKP: u64 = 7;
const LABEL_PUB: i64 = -1;

/// A public key encoded as a `COSE_Key`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoseKey {
	/// ML-DSA signing public key.
	MlDsa87(ml_dsa::VerifyingKey),
	/// Hybrid HPKE recipient public key.
	MlKem1024P384Hpke(hpke::EncapsulationKey),
}

impl CoseKey {
	/// Parse a key record that must match `pinned`.
	///
	/// # Errors
	///
	/// Returns an error if the record is malformed, the public key is invalid
	/// or unsupported, or its key ID does not match `pinned`.
	pub fn parse(record: &[u8], pinned: &KeyId) -> Result<Self, Error> {
		let record = cbor::decode(record)?;
		let (key, public_key) = Self::from_record(&record)?;
		if KeyId::from_parts(key.suite(), public_key) != *pinned {
			return Err(Error::KeyId);
		}
		Ok(key)
	}

	/// Parse a key record without checking its key ID.
	///
	/// # Errors
	///
	/// Returns an error if the record is malformed or the public key is
	/// invalid or unsupported.
	pub fn from_cbor(record: &[u8]) -> Result<Self, Error> {
		Self::from_record(&cbor::decode(record)?).map(|(key, _)| key)
	}

	pub(crate) fn from_record<'v>(
		record: &'v Value<'_>,
	) -> Result<(Self, &'v [u8]), Error> {
		let [cose_key] = record.as_record(ObjectType::PublicKey)?;
		let [kty, alg, public_key] = cose_key
			.fields([LABEL_KTY, LABEL_ALG, LABEL_PUB])
			.ok_or(Error::PublicKey)?;
		if *kty != Value::Uint(KTY_AKP) {
			return Err(Error::PublicKey);
		}
		let bytes = public_key.as_bytes().ok_or(Error::PublicKey)?;
		let key = match alg.as_int().and_then(Suite::from_alg) {
			Some(Suite::MlDsa87) => ml_dsa::VerifyingKey::from_bytes(bytes)
				.map(Self::MlDsa87)
				.map_err(|_| Error::PublicKey),
			Some(Suite::MlKem1024P384Hpke) => {
				hpke::EncapsulationKey::from_bytes(bytes)
					.map(Self::MlKem1024P384Hpke)
					.map_err(|_| Error::PublicKey)
			}
			Some(Suite::P256Legacy) | None => Err(Error::PublicKey),
		}?;
		Ok((key, bytes))
	}

	pub(crate) fn suite(&self) -> Suite {
		match self {
			Self::MlDsa87(_) => Suite::MlDsa87,
			Self::MlKem1024P384Hpke(_) => Suite::MlKem1024P384Hpke,
		}
	}

	pub(crate) fn record(&self) -> Value<'static> {
		let public_key = Value::OwnedBytes(match self {
			Self::MlDsa87(key) => key.to_bytes().to_vec(),
			Self::MlKem1024P384Hpke(key) => key.to_bytes().to_vec(),
		});
		Value::record(
			ObjectType::PublicKey,
			[cose_key_map(self.suite(), public_key)],
		)
	}

	/// The key record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		self.record().encode()
	}

	/// The key ID that pins this key.
	#[must_use]
	pub fn key_id(&self) -> KeyId {
		match self {
			Self::MlDsa87(key) => {
				KeyId::from_parts(self.suite(), &key.to_bytes())
			}
			Self::MlKem1024P384Hpke(key) => {
				KeyId::from_parts(self.suite(), &key.to_bytes())
			}
		}
	}
}

pub(crate) fn cose_key_map(suite: Suite, public_key: Value<'_>) -> Value<'_> {
	Value::Map(vec![
		(Value::int(LABEL_KTY), Value::Uint(KTY_AKP)),
		(Value::int(LABEL_ALG), Value::int(suite.alg())),
		(Value::int(LABEL_PUB), public_key),
	])
}
