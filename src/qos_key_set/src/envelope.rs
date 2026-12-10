use crate::{
	Error, Jwk, KemKeyId, TypedKeyId,
	alg::ML_KEM_1024_HPKE,
	base64url,
	hpke::{self, DecapsulationKey},
	object::Object,
};
use serde::Deserialize;
use zeroize::Zeroizing;

/// An ML-KEM-1024 HPKE envelope: a `qos_json` object with the
/// members `alg`, `ciphertext`, `enc` and `kid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
	kid: [u8; 32],
	enc: Vec<u8>,
	ciphertext: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeJson {
	alg: String,
	#[serde(with = "base64url")]
	ciphertext: Vec<u8>,
	#[serde(with = "base64url")]
	enc: Vec<u8>,
	#[serde(with = "base64url")]
	kid: Vec<u8>,
}

const ENC_LEN: usize = 1568;

fn info(kid: &[u8; 32], label: &str) -> String {
	let kid = base64url::encode(kid);
	format!(
		r#"["qos_key_set/v1/envelope","{ML_KEM_1024_HPKE}","{kid}","{label}"]"#
	)
}

impl Envelope {
	pub(crate) fn seal(
		key: &Jwk,
		kid: &KemKeyId,
		label: &str,
		aad: &[u8],
		plaintext: &[u8],
	) -> Result<Self, Error> {
		let kid = kid.key_id().digest();
		let (enc, ciphertext) =
			hpke::seal(key, info(kid, label).as_bytes(), aad, plaintext)?;
		Ok(Self { kid: *kid, enc, ciphertext })
	}

	pub(crate) fn open(
		&self,
		key: &DecapsulationKey,
		kid: &KemKeyId,
		label: &str,
		aad: &[u8],
	) -> Result<Zeroizing<Vec<u8>>, Error> {
		if kid.key_id().digest() != &self.kid {
			return Err(Error::Decryption);
		}
		key.open(
			&self.enc,
			info(&self.kid, label).as_bytes(),
			aad,
			&self.ciphertext,
		)
	}

	/// Parse an envelope.
	///
	/// # Errors
	///
	/// Returns [`Error::Envelope`] for a member other than the four, a
	/// duplicate member, another `alg`, a value that is not canonical
	/// base64url, a `kid` that is not 32 bytes or an `enc` that is not 1,568
	/// bytes.
	pub fn from_json(json: &[u8]) -> Result<Self, Error> {
		let Object(parsed): Object<EnvelopeJson> =
			qos_json::from_slice(json).map_err(|_| Error::Envelope)?;
		if parsed.alg != ML_KEM_1024_HPKE || parsed.enc.len() != ENC_LEN {
			return Err(Error::Envelope);
		}
		Ok(Self {
			kid: parsed.kid.try_into().map_err(|_| Error::Envelope)?,
			enc: parsed.enc,
			ciphertext: parsed.ciphertext,
		})
	}

	/// The envelope as QOS canonical JSON.
	#[must_use]
	pub fn to_json(&self) -> String {
		format!(
			r#"{{"alg":"{ML_KEM_1024_HPKE}","ciphertext":"{}","enc":"{}","kid":"{}"}}"#,
			base64url::encode(&self.ciphertext),
			base64url::encode(&self.enc),
			base64url::encode(&self.kid),
		)
	}
}
