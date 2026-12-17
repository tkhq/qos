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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoseKey {
	/// ML-DSA signing public key.
	MlDsa87(ml_dsa::VerifyingKey),
	/// Hybrid HPKE recipient public key.
	MlKem1024P384Hpke(hpke::EncapsulationKey),
}

impl CoseKey {
	/// Parse a key record and check that the key hashes to the id the caller
	/// already trusts.
	///
	/// # Errors
	///
	/// Returns an error if the record is malformed, the public key is invalid
	/// or unsupported, or its key ID does not match `pinned`.
	pub fn parse(record: &[u8], pinned: &KeyId) -> Result<Self, Error> {
		let key = Self::from_record(&cbor::decode(record)?)?;
		if key.key_id() != *pinned {
			return Err(Error::KeyId);
		}
		Ok(key)
	}

	pub(crate) fn from_record(record: &Value<'_>) -> Result<Self, Error> {
		let [cose_key] = record.as_record(ObjectType::PublicKey)?;
		let [kty, alg, public_key] = cose_key
			.fields([LABEL_KTY, LABEL_ALG, LABEL_PUB])
			.ok_or(Error::PublicKey)?;
		if *kty != Value::Uint(KTY_AKP) {
			return Err(Error::PublicKey);
		}
		let bytes = public_key.as_bytes().ok_or(Error::PublicKey)?;
		match alg.as_int().and_then(Suite::from_alg) {
			Some(Suite::MlDsa87) => ml_dsa::VerifyingKey::from_bytes(bytes)
				.map(Self::MlDsa87)
				.map_err(|_| Error::PublicKey),
			Some(Suite::MlKem1024P384Hpke) => {
				hpke::EncapsulationKey::from_bytes(bytes)
					.map(Self::MlKem1024P384Hpke)
					.map_err(|_| Error::PublicKey)
			}
			_ => Err(Error::PublicKey),
		}
	}

	/// The algorithm suite of the key.
	#[must_use]
	pub fn suite(&self) -> Suite {
		match self {
			Self::MlDsa87(_) => Suite::MlDsa87,
			Self::MlKem1024P384Hpke(_) => Suite::MlKem1024P384Hpke,
		}
	}

	/// The raw public key bytes.
	#[must_use]
	pub fn public_key(&self) -> &[u8] {
		match self {
			Self::MlDsa87(key) => key.as_bytes(),
			Self::MlKem1024P384Hpke(key) => key.as_bytes(),
		}
	}

	pub(crate) fn cose_key(&self) -> Value<'_> {
		Value::Map(vec![
			(Value::int(LABEL_KTY), Value::Uint(KTY_AKP)),
			(Value::int(LABEL_ALG), Value::int(self.suite().alg())),
			(Value::int(LABEL_PUB), Value::Bytes(self.public_key())),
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
