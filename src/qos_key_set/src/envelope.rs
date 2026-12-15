use crate::{
	Error, ObjectType, OneTimeTargetKeyId, TypedKeyId,
	alg::Suite,
	cbor::{self, Value},
	domain::EncryptionDomain,
	hpke::ENC_LEN,
};

const TAG_LEN: usize = 16;

/// An HPKE base-mode encryption envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
	kid: [u8; 32],
	enc: [u8; ENC_LEN],
	ciphertext: Vec<u8>,
}

fn alg() -> Value<'static> {
	Value::int(Suite::MlKem1024P384Hpke.alg())
}

pub(crate) fn hpke_info(
	kid: &OneTimeTargetKeyId,
	domain: EncryptionDomain,
) -> Vec<u8> {
	Value::record(
		ObjectType::EnvelopeInfo,
		[alg(), Value::Bytes(kid.key_id().digest()), domain.record()],
	)
	.encode()
}

impl Envelope {
	pub(crate) fn new(
		kid: &OneTimeTargetKeyId,
		enc: &[u8; ENC_LEN],
		ciphertext: Vec<u8>,
	) -> Self {
		Self { kid: *kid.key_id().digest(), enc: *enc, ciphertext }
	}

	pub(crate) fn parts_for_recipient(
		&self,
		kid: &OneTimeTargetKeyId,
	) -> Result<(&[u8; ENC_LEN], &[u8]), Error> {
		if kid.key_id().digest() != &self.kid {
			return Err(Error::Decryption);
		}
		Ok((&self.enc, &self.ciphertext))
	}

	/// Parse an envelope.
	///
	/// # Errors
	///
	/// Returns an error if the envelope is malformed or uses an unsupported
	/// suite.
	pub fn from_cbor(bytes: &[u8]) -> Result<Self, Error> {
		let value = cbor::decode(bytes)?;
		let [alg_value, kid, enc, ciphertext] =
			value.as_record(ObjectType::Envelope)?;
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
