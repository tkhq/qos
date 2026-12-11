use crate::{
	Error, KemKeyId, ObjectType, TypedKeyId,
	alg::Suite,
	cbor::{self, Value},
	context::{self, EncryptContext},
	cose_key::CoseKey,
	hpke::{self, DecapsulationKey, ENC_LEN},
	role::EncryptionRole,
};
use zeroize::Zeroizing;

const TAG_LEN: usize = 16;

/// An HPKE base mode envelope (type 8): `alg`, the recipient `kid`, the
/// encapsulated key `enc` and the AEAD `ciphertext`. `alg` names the suite;
/// ML-KEM-1024 HPKE is the only one today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
	kid: [u8; 32],
	enc: [u8; ENC_LEN],
	ciphertext: Vec<u8>,
}

fn alg() -> Value<'static> {
	Value::int(Suite::MlKem1024Hpke.alg())
}

fn info<R: EncryptionRole>(kid: &[u8; 32], ctx: EncryptContext<R>) -> Vec<u8> {
	Value::record(
		ObjectType::EnvelopeInfo,
		[alg(), Value::Bytes(kid), context::record(ctx.label())],
	)
	.encode()
}

impl Envelope {
	pub(crate) fn seal<R: EncryptionRole>(
		key: &CoseKey,
		kid: &KemKeyId,
		ctx: EncryptContext<R>,
		aad: &[u8],
		plaintext: &[u8],
	) -> Result<Self, Error> {
		let kid = kid.key_id().digest();
		let (enc, ciphertext) =
			hpke::seal(key, &info(kid, ctx), aad, plaintext)?;
		Ok(Self { kid: *kid, enc, ciphertext })
	}

	pub(crate) fn open<R: EncryptionRole>(
		&self,
		key: &DecapsulationKey,
		kid: &KemKeyId,
		ctx: EncryptContext<R>,
		aad: &[u8],
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		if kid.key_id().digest() != &self.kid {
			return Err(Error::Decryption);
		}
		key.open(&self.enc, &info(&self.kid, ctx), aad, &self.ciphertext)
	}

	/// Parse an envelope.
	///
	/// # Errors
	///
	/// Returns [`Error::Cbor`] for input that is not strict deterministic
	/// CBOR, [`Error::Schema`] or [`Error::UnknownType`] for a map that is
	/// not an envelope, and [`Error::Envelope`] for another `alg`, a `kid`
	/// that is not 32 bytes, an `enc` that is not 1,568 bytes or a
	/// `ciphertext` shorter than 16 bytes.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		let value = cbor::decode(bytes)?;
		let [alg_value, kid, enc, ciphertext] =
			value.typed(ObjectType::Envelope)?;
		let ciphertext = ciphertext.as_bytes().ok_or(Error::Envelope)?;
		if *alg_value != alg() || ciphertext.len() < TAG_LEN {
			return Err(Error::Envelope);
		}
		Ok(Self {
			kid: kid.as_byte_array().ok_or(Error::Envelope)?,
			enc: enc.as_byte_array().ok_or(Error::Envelope)?,
			ciphertext: ciphertext.to_vec(),
		})
	}

	/// The envelope in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		Value::record(
			ObjectType::Envelope,
			[
				alg(),
				Value::Bytes(&self.kid),
				Value::Bytes(&self.enc),
				Value::Bytes(&self.ciphertext),
			],
		)
		.encode()
	}
}
