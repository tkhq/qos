use crate::{
	Error, Jwk, KeyId,
	alg::ML_DSA_87,
	base64url,
	ml_dsa::{self, SIGNATURE_LEN, SigningKey},
};
use std::{fmt, str::FromStr};

/// An ML-DSA-87 JWS in compact serialization with a detached payload:
/// `BASE64URL(protected) ".." BASE64URL(signature)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
	protected: String,
	signature: Vec<u8>,
}

fn protected(label: &str, kid: &KeyId) -> String {
	let kid = base64url::encode(kid.digest());
	base64url::encode(
		format!(
			r#"{{"alg":"{ML_DSA_87}","crit":["ctx"],"ctx":"{label}","kid":"{kid}","typ":"qos-sig"}}"#
		)
		.as_bytes(),
	)
}

fn signing_input(protected: &str, msg: &[u8]) -> Vec<u8> {
	let mut input = String::with_capacity(
		protected
			.len()
			.saturating_add(1)
			.saturating_add(base64url::encoded_len(msg.len())),
	);
	input.push_str(protected);
	input.push('.');
	base64url::encode_into(&mut input, msg);
	input.into_bytes()
}

impl Signature {
	pub(crate) fn sign(
		key: &SigningKey,
		kid: &KeyId,
		label: &str,
		msg: &[u8],
	) -> Result<Self, Error> {
		let protected = protected(label, kid);
		let signature = key.sign(&signing_input(&protected, msg))?;
		Ok(Self { protected, signature })
	}

	pub(crate) fn verify(
		&self,
		key: &Jwk,
		kid: &KeyId,
		label: &str,
		msg: &[u8],
	) -> Result<(), Error> {
		if self.protected != protected(label, kid) {
			return Err(Error::Signature);
		}
		ml_dsa::verify(
			key,
			&signing_input(&self.protected, msg),
			&self.signature,
		)
	}
}

impl fmt::Display for Signature {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "{}..{}", self.protected, base64url::encode(&self.signature))
	}
}

impl FromStr for Signature {
	type Err = Error;

	fn from_str(text: &str) -> Result<Self, Error> {
		let (protected, signature) =
			text.split_once("..").ok_or(Error::Signature)?;
		base64url::decode(protected).map_err(|_| Error::Signature)?;
		let signature =
			base64url::decode(signature).map_err(|_| Error::Signature)?;
		if signature.len() != SIGNATURE_LEN {
			return Err(Error::Signature);
		}
		Ok(Self { protected: protected.to_owned(), signature })
	}
}
