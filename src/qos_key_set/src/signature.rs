use crate::{
	Error, KeyId, ObjectType,
	alg::Suite,
	cbor::{self, Value},
	context::{self, SignContext},
	cose_key::CoseKey,
	ml_dsa::{self, SIGNATURE_LEN, SigningKey},
	role::SigningRole,
};
use zeroize::Zeroizing;

const TAG_COSE_SIGN1: u64 = 18;
const TYP: &str = "application/qos-sig";

/// A signature record (type 5): a tagged `COSE_Sign1` with an empty
/// unprotected header and a detached payload. `alg` in the protected header
/// identifies the signature scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
	kid: [u8; 32],
	signature: Box<[u8; SIGNATURE_LEN]>,
}

fn protected_header(kid: &[u8; 32]) -> Vec<u8> {
	Value::Map(vec![
		(Value::Uint(1), Value::int(Suite::MlDsa87.alg())),
		(Value::Uint(4), Value::Bytes(kid)),
		(Value::Uint(16), Value::Text(TYP)),
	])
	.encode()
}

fn sig_structure(
	protected: &[u8],
	label: &str,
	msg: &[u8],
) -> Zeroizing<Vec<u8>> {
	let aad = context::record(label).encode();
	Zeroizing::new(
		Value::Array(vec![
			Value::Text("Signature1"),
			Value::Bytes(protected),
			Value::Bytes(&aad),
			Value::Bytes(msg),
		])
		.encode(),
	)
}

impl Signature {
	pub(crate) fn sign<R: SigningRole>(
		key: &SigningKey,
		kid: &KeyId,
		ctx: SignContext<R>,
		msg: &[u8],
	) -> Result<Self, Error> {
		let kid = *kid.digest();
		let signature = key.sign(&sig_structure(
			&protected_header(&kid),
			ctx.label(),
			msg,
		))?;
		Ok(Self { kid, signature })
	}

	pub(crate) fn verify<R: SigningRole>(
		&self,
		key: &CoseKey,
		kid: &KeyId,
		ctx: SignContext<R>,
		msg: &[u8],
	) -> Result<(), Error> {
		if *kid.digest() != self.kid {
			return Err(Error::Signature);
		}
		ml_dsa::verify(
			key,
			&sig_structure(&self.protected_header(), ctx.label(), msg),
			&self.signature[..],
		)
	}

	pub(crate) fn protected_header(&self) -> Vec<u8> {
		protected_header(&self.kid)
	}

	pub(crate) fn value<'a>(&'a self, protected: &'a [u8]) -> Value<'a> {
		Value::record(
			ObjectType::Signature,
			[Value::Tag(
				TAG_COSE_SIGN1,
				Box::new(Value::Array(vec![
					Value::Bytes(protected),
					Value::Map(Vec::new()),
					Value::Null,
					Value::Bytes(&self.signature[..]),
				])),
			)],
		)
	}

	pub(crate) fn from_value(value: &Value<'_>) -> Result<Self, Error> {
		let [sign1] = value.as_record(ObjectType::Signature)?;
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
		let [_, kid, _] = header.fields([1, 4, 16]).ok_or(Error::Signature)?;
		let kid = kid.as_byte_array().ok_or(Error::Signature)?;
		if protected != protected_header(&kid) {
			return Err(Error::Signature);
		}
		let signature = signature
			.as_byte_array::<SIGNATURE_LEN>()
			.ok_or(Error::Signature)?;
		Ok(Self { kid, signature: Box::new(signature) })
	}

	/// The signature record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		self.value(&self.protected_header()).encode()
	}

	/// Parse a signature record.
	///
	/// # Errors
	///
	/// Returns [`Error::Cbor`] for input that is not strict deterministic
	/// CBOR, [`Error::Schema`] or [`Error::UnknownType`] for a map that is
	/// not a signature record, and [`Error::Signature`] for a `COSE_Sign1` that
	/// is not tagged 18, has another number of items, a protected header that
	/// does not contain exactly a supported `alg`, a 32-byte `kid` and the QOS
	/// `typ`, a non-empty unprotected header, an attached payload or a
	/// signature of the wrong length for its suite.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		Self::from_value(&cbor::decode(bytes)?)
	}
}
