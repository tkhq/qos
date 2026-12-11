//! Strict base64url without padding (RFC 4648 section 5).
//!
//! Use [`deserialize`] as a serde adapter on byte fields of `qos_json`
//! objects: `#[serde(deserialize_with = "qos_key_set::base64url::deserialize")]`.

use crate::Error;
use base64ct::{Base64UrlUnpadded, Encoding};
use core::fmt;
use serde::{Deserializer, Serializer, de};

/// Encode bytes as base64url without padding.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
	Base64UrlUnpadded::encode_string(bytes)
}

/// Decode base64url without padding, in constant time.
///
/// # Errors
///
/// Returns [`Error::Base64Url`] for padding, a character outside the
/// alphabet, an impossible length or non-zero trailing bits, so every byte
/// string has exactly one accepted text form.
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
	Base64UrlUnpadded::decode_vec(text).map_err(|_| Error::Base64Url)
}

/// Serialize bytes as a base64url string.
///
/// # Errors
///
/// Returns the serializer's error.
pub fn serialize<S: Serializer>(
	bytes: &[u8],
	serializer: S,
) -> Result<S::Ok, S::Error> {
	serializer.serialize_str(&encode(bytes))
}

/// Deserialize bytes from a strict base64url string.
///
/// # Errors
///
/// Returns an error if the value is not a string or not canonical base64url.
pub fn deserialize<'de, D: Deserializer<'de>>(
	deserializer: D,
) -> Result<Vec<u8>, D::Error> {
	deserializer.deserialize_str(Base64UrlVisitor)
}

struct Base64UrlVisitor;

impl de::Visitor<'_> for Base64UrlVisitor {
	type Value = Vec<u8>;

	fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("a string")
	}

	fn visit_str<E: de::Error>(self, text: &str) -> Result<Vec<u8>, E> {
		decode(text).map_err(E::custom)
	}
}
