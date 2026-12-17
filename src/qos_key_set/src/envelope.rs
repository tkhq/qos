use crate::{
	Error, ObjectType, TypedKeyId,
	alg::Suite,
	cbor::{self, Value},
	domain::domain_record,
};
use qos_crypto::hpke::SealedMessage;

/// An HPKE base-mode encryption envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
	kid: [u8; 32],
	sealed: SealedMessage,
}

fn alg() -> Value<'static> {
	Value::int(Suite::MlKem1024P384Hpke.alg())
}

pub(crate) fn hpke_info(kid: &impl TypedKeyId, label: &'static str) -> Vec<u8> {
	Value::record(
		ObjectType::EnvelopeInfo,
		[alg(), Value::Bytes(kid.key_id().digest()), domain_record(label)],
	)
	.encode()
}

impl Envelope {
	pub(crate) fn new(kid: &impl TypedKeyId, sealed: SealedMessage) -> Self {
		Self { kid: *kid.key_id().digest(), sealed }
	}

	pub(crate) fn sealed_for_recipient(
		&self,
		kid: &impl TypedKeyId,
	) -> Result<&SealedMessage, Error> {
		if kid.key_id().digest() != &self.kid {
			return Err(Error::Decryption);
		}
		Ok(&self.sealed)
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
		if *alg_value != alg() {
			return Err(Error::Envelope);
		}
		Ok(Self {
			kid: kid.as_byte_array().ok_or(Error::Envelope)?,
			sealed: SealedMessage::from_parts(
				enc.as_bytes().ok_or(Error::Envelope)?,
				ciphertext.to_vec(),
			)
			.map_err(|_| Error::Envelope)?,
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
				Value::Bytes(self.sealed.enc()),
				Value::Bytes(self.sealed.ciphertext()),
			],
		)
		.encode()
	}
}
