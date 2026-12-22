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
///
/// Rejects padding and noncanonical encodings.
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
	Base64UrlUnpadded::decode_vec(text)
}

/// Decode a fixed-size field without allocating.
///
/// # Errors
///
/// Rejects invalid encodings and lengths other than N bytes.
pub fn decode_array<const N: usize>(text: &str) -> Result<[u8; N], Error> {
	let mut bytes = [0; N];
	if Base64UrlUnpadded::decode(text, &mut bytes)?.len() != N {
		return Err(Error::InvalidLength);
	}
	Ok(bytes)
}

#[cfg(test)]
mod tests {
	use super::{Error, decode, decode_array, encode};

	#[test]
	fn base64url_round_trips_every_tail_length_and_rejects_non_canonical_text()
	{
		for (bytes, text) in [
			(b"".as_slice(), ""),
			(b"f", "Zg"),
			(b"\xfb\xff", "-_8"),
			(b"foo", "Zm9v"),
		] {
			assert_eq!(encode(bytes), text);
			assert_eq!(decode(text).unwrap(), bytes);
		}

		for text in ["A", "AB", "AAB", "AA==", "AA AA", "AA+/", "AAAA\n"] {
			assert_eq!(decode(text), Err(Error::InvalidEncoding), "{text:?}");
		}
	}

	#[test]
	fn fixed_size_fields_require_exact_length() {
		assert_eq!(decode_array::<2>("-_8"), Ok([251, 255]));
		assert_eq!(decode_array::<1>("-_8"), Err(Error::InvalidLength));
		assert_eq!(decode_array::<3>("-_8"), Err(Error::InvalidLength));
	}
}
