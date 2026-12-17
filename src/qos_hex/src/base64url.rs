//! Canonical unpadded base64url (RFC 4648 section 5).
pub use base64ct::Error;
use base64ct::{Base64UrlUnpadded, Encoding};

/// Encode a byte string without padding.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
	Base64UrlUnpadded::encode_string(bytes)
}

/// Decode a byte string.
///
/// # Errors
/// Rejects padding and noncanonical encodings.
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
	Base64UrlUnpadded::decode_vec(text)
}

/// Decode a fixed-size field without allocating.
///
/// # Errors
/// Rejects invalid encodings and lengths other than N bytes.
pub fn decode_array<const N: usize>(text: &str) -> Result<[u8; N], Error> {
	let mut bytes = [0; N];
	if Base64UrlUnpadded::decode(text, &mut bytes)?.len() != N {
		return Err(Error::InvalidLength);
	}
	Ok(bytes)
}

/// Deserialize a base64url string into bytes.
///
/// # Errors
/// Rejects non-string values and invalid encodings.
#[cfg(feature = "serde")]
pub fn deserialize<'de, D: serde::Deserializer<'de>>(
	deserializer: D,
) -> Result<Vec<u8>, D::Error> {
	use serde::Deserialize;
	let text = String::deserialize(deserializer)?;
	decode(&text).map_err(serde::de::Error::custom)
}
