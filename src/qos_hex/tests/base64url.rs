//! Strict base64url encoding and decoding.
use qos_hex::base64url::{self, Error};

#[test]
fn base64url_round_trips_every_tail_length_and_rejects_non_canonical_text() {
	for (bytes, text) in [
		(b"".as_slice(), ""),
		(b"f", "Zg"),
		(b"\xfb\xff", "-_8"),
		(b"foo", "Zm9v"),
	] {
		assert_eq!(base64url::encode(bytes), text);
		assert_eq!(base64url::decode(text).unwrap(), bytes);
	}

	for text in ["A", "AB", "AAB", "AA==", "AA AA", "AA+/", "AAAA\n"] {
		assert_eq!(
			base64url::decode(text),
			Err(Error::InvalidEncoding),
			"{text:?}"
		);
	}
}

#[test]
fn fixed_size_fields_require_exact_length() {
	assert_eq!(base64url::decode_array::<2>("-_8"), Ok([251, 255]));
	assert_eq!(base64url::decode_array::<1>("-_8"), Err(Error::InvalidLength));
	assert_eq!(base64url::decode_array::<3>("-_8"), Err(Error::InvalidLength));
}
