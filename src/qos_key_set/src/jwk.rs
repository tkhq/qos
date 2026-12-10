use crate::{
	Error,
	alg::{JwkSuite, Suite},
	base64url,
	hpke::is_valid_encapsulation_key,
	object::Object,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};

/// A public key as a JWK of key type `AKP` with exactly the members `alg`,
/// `kty` and `pub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwk {
	suite: JwkSuite,
	public_key: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JwkJson {
	alg: String,
	kty: String,
	#[serde(rename = "pub", with = "base64url")]
	public_key: Vec<u8>,
}

const KTY: &str = "AKP";

impl Jwk {
	pub(crate) fn new(suite: JwkSuite, public_key: Vec<u8>) -> Self {
		Self { suite, public_key }
	}

	/// Parse a JWK and check that it hashes to the id the caller already trusts.
	///
	/// # Errors
	///
	/// Returns [`Error::PublicKey`] for any member other than `alg`, `kty` and
	/// `pub`, a duplicate member, an unknown `alg`, a wrong `pub` length or an
	/// ML-KEM-1024 key that fails the FIPS 203 check, and [`Error::KeyId`] if the
	/// key does not hash to `pinned`.
	pub fn parse(json: &[u8], pinned: &KeyId) -> Result<Self, Error> {
		let Object(parsed): Object<JwkJson> =
			qos_json::from_slice(json).map_err(|_| Error::PublicKey)?;
		let key = Self::try_from(parsed)?;
		if key.key_id() != *pinned {
			return Err(Error::KeyId);
		}
		Ok(key)
	}

	/// The algorithm suite of the key.
	#[must_use]
	pub fn suite(&self) -> Suite {
		self.suite.into()
	}

	/// The raw public key bytes.
	#[must_use]
	pub fn public_key(&self) -> &[u8] {
		&self.public_key
	}

	/// The JWK as QOS canonical JSON.
	#[must_use]
	pub fn to_json(&self) -> String {
		format!(
			r#"{{"alg":"{}","kty":"{KTY}","pub":"{}"}}"#,
			self.suite.alg(),
			base64url::encode(&self.public_key),
		)
	}

	/// The key id: the suite name and the RFC 7638 thumbprint of the JWK.
	#[must_use]
	pub fn key_id(&self) -> KeyId {
		self.to_json_with_id().1
	}

	pub(crate) fn to_json_with_id(&self) -> (String, KeyId) {
		let json = self.to_json();
		let id = KeyId {
			suite: self.suite.into(),
			digest: Sha256::digest(&json).into(),
		};
		(json, id)
	}
}

impl TryFrom<JwkJson> for Jwk {
	type Error = Error;

	fn try_from(parsed: JwkJson) -> Result<Self, Error> {
		let suite = JwkSuite::from_alg(&parsed.alg).ok_or(Error::PublicKey)?;
		if parsed.kty != KTY
			|| parsed.public_key.len() != suite.public_key_len()
			|| (suite == JwkSuite::MlKem1024Hpke
				&& !is_valid_encapsulation_key(&parsed.public_key))
		{
			return Err(Error::PublicKey);
		}
		Ok(Self::new(suite, parsed.public_key))
	}
}

/// A key id: a suite name, a colon and the base64url SHA-256 digest of the
/// key's JWK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId {
	suite: Suite,
	digest: [u8; 32],
}

impl KeyId {
	/// The id of a legacy P-256 key: SHA-256 of its 130-byte encoding.
	pub(crate) fn p256(encoding: &[u8]) -> Self {
		Self {
			suite: Suite::P256Legacy,
			digest: Sha256::digest(encoding).into(),
		}
	}

	/// The suite the id names.
	#[must_use]
	pub fn suite(&self) -> Suite {
		self.suite
	}

	/// The SHA-256 digest, which a JWS header or an envelope carries as `kid`.
	#[must_use]
	pub fn digest(&self) -> &[u8; 32] {
		&self.digest
	}
}

impl fmt::Display for KeyId {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(
			f,
			"{}:{}",
			self.suite.text_name(),
			base64url::encode(&self.digest)
		)
	}
}

impl FromStr for KeyId {
	type Err = Error;

	fn from_str(text: &str) -> Result<Self, Error> {
		let (name, digest) = text.split_once(':').ok_or(Error::KeyId)?;
		let suite = Suite::from_text_name(name).ok_or(Error::KeyId)?;
		let digest = base64url::decode(digest)
			.map_err(|_| Error::KeyId)?
			.try_into()
			.map_err(|_| Error::KeyId)?;
		Ok(Self { suite, digest })
	}
}
