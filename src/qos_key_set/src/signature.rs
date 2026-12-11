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
/// names the scheme; ML-DSA-87 is the only one today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
	protected: Vec<u8>,
	signature: Box<[u8; SIGNATURE_LEN]>,
}

fn protected(kid: &KeyId) -> Vec<u8> {
	Value::Map(vec![
		(Value::Uint(1), Value::int(kid.suite().alg())),
		(Value::Uint(4), Value::Bytes(kid.digest())),
		(Value::Uint(16), Value::Text(TYP)),
	])
	.encode()
}

/// Check that `protected` is the strict `Header` of an ML-DSA-87
/// signature: exactly `alg`, `kid` and `typ`.
fn check_protected(protected: &[u8]) -> Result<(), Error> {
	let header = cbor::decode(protected).map_err(|_| Error::Signature)?;
	let [alg, kid, typ] = header.fields([1, 4, 16]).ok_or(Error::Signature)?;
	if alg.as_int().and_then(Suite::from_alg) != Some(Suite::MlDsa87)
		|| kid.as_byte_array::<32>().is_none()
		|| *typ != Value::Text(TYP)
	{
		return Err(Error::Signature);
	}
	Ok(())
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
		let protected = protected(kid);
		let signature =
			key.sign(&sig_structure(&protected, ctx.label(), msg))?;
		Ok(Self { protected, signature })
	}

	pub(crate) fn verify<R: SigningRole>(
		&self,
		key: &CoseKey,
		kid: &KeyId,
		ctx: SignContext<R>,
		msg: &[u8],
	) -> Result<(), Error> {
		let expected = protected(kid);
		if self.protected != expected {
			return Err(Error::Signature);
		}
		ml_dsa::verify(
			key,
			&sig_structure(&expected, ctx.label(), msg),
			&self.signature[..],
		)
	}

	pub(crate) fn value(&self) -> Value<'_> {
		Value::record(
			ObjectType::Signature,
			[Value::Tag(
				TAG_COSE_SIGN1,
				Box::new(Value::Array(vec![
					Value::Bytes(&self.protected),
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
		check_protected(protected)?;
		let signature = signature
			.as_byte_array::<SIGNATURE_LEN>()
			.ok_or(Error::Signature)?;
		Ok(Self {
			protected: protected.to_vec(),
			signature: Box::new(signature),
		})
	}

	/// The signature record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		self.value().encode()
	}

	/// Parse a signature record.
	///
	/// # Errors
	///
	/// Returns [`Error::Cbor`] for input that is not strict deterministic
	/// CBOR, [`Error::Schema`] or [`Error::UnknownType`] for a map that is
	/// not a signature record, and [`Error::Signature`] for a `COSE_Sign1` that
	/// is not tagged 18, has another number of items, a protected header that
	/// is not exactly the ML-DSA-87 `alg`, a 32-byte `kid` and the QOS
	/// `typ`, a non-empty unprotected header, an attached payload or a
	/// signature that is not 4,627 bytes.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		Self::from_value(&cbor::decode(bytes)?)
	}
}
