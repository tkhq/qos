use crate::{
	Error, ObjectType, SigningKeyId,
	alg::Suite,
	cbor::{self, Value},
	domain::SigningDomain,
};
use qos_crypto::ml_dsa;

const TAG_COSE_SIGN1: u64 = 18;
const LABEL_ALG: i64 = 1;
const LABEL_KID: i64 = 4;

/// A detached `COSE_Sign1` signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
	kid: [u8; 32],
	signature: ml_dsa::Signature,
}

fn protected_header(kid: &[u8; 32]) -> Vec<u8> {
	Value::Map(vec![
		(Value::int(LABEL_ALG), Value::int(Suite::MlDsa87.alg())),
		(Value::int(LABEL_KID), Value::Bytes(kid)),
	])
	.encode()
}

pub(crate) fn signing_input<Id: SigningKeyId>(
	kid: &Id,
	domain: SigningDomain<Id>,
	msg: &[u8],
) -> Vec<u8> {
	let protected = protected_header(kid.key_id().digest());
	let external_aad = domain.record().encode();
	Value::Array(vec![
		Value::Text("Signature1"),
		Value::Bytes(&protected),
		Value::Bytes(&external_aad),
		Value::Bytes(msg),
	])
	.encode()
}

impl Signature {
	pub(crate) fn new(
		kid: &impl SigningKeyId,
		signature: ml_dsa::Signature,
	) -> Self {
		Self { kid: *kid.key_id().digest(), signature }
	}

	pub(crate) fn signature_for(
		&self,
		kid: &impl SigningKeyId,
	) -> Result<&ml_dsa::Signature, Error> {
		if *kid.key_id().digest() != self.kid {
			return Err(Error::Signature);
		}
		Ok(&self.signature)
	}

	pub(crate) fn protected_header(&self) -> Vec<u8> {
		protected_header(&self.kid)
	}

	pub(crate) fn record<'a>(&'a self, protected: &'a [u8]) -> Value<'a> {
		Value::record(
			ObjectType::Signature,
			[Value::Tag(
				TAG_COSE_SIGN1,
				Box::new(Value::Array(vec![
					Value::Bytes(protected),
					Value::Map(Vec::new()),
					Value::Null,
					Value::Bytes(self.signature.as_bytes()),
				])),
			)],
		)
	}

	pub(crate) fn from_record(record: &Value<'_>) -> Result<Self, Error> {
		let [sign1] = record.as_record(ObjectType::Signature)?;
		let Value::Tag(TAG_COSE_SIGN1, sign1) = sign1 else {
			return Err(Error::Signature);
		};
		let [protected, unprotected, payload, signature] =
			sign1.as_array().ok_or(Error::Signature)?;
		if *unprotected != Value::Map(Vec::new()) || *payload != Value::Null {
			return Err(Error::Signature);
		}
		let protected = protected.as_bytes().ok_or(Error::Signature)?;
		let header = cbor::decode(protected).map_err(|_| Error::Signature)?;
		let [alg, kid] =
			header.fields([LABEL_ALG, LABEL_KID]).ok_or(Error::Signature)?;
		let kid = kid.as_byte_array().ok_or(Error::Signature)?;
		if alg.as_int() != Some(Suite::MlDsa87.alg()) {
			return Err(Error::Signature);
		}
		let signature = ml_dsa::Signature::from_bytes(
			signature.as_bytes().ok_or(Error::Signature)?,
		)
		.map_err(|_| Error::Signature)?;
		Ok(Self { kid, signature })
	}

	/// The signature record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		self.record(&self.protected_header()).encode()
	}

	/// Parse a signature record.
	///
	/// # Errors
	///
	/// Returns an error if the signature record is malformed or uses an
	/// unsupported algorithm.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		Self::from_record(&cbor::decode(bytes)?)
	}
}
