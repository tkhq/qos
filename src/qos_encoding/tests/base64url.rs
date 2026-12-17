//! Strict base64url encoding and decoding.
use qos_encoding::base64url;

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
		assert!(base64url::decode(text).is_err(), "{text:?}");
	}
}

#[test]
fn fixed_size_fields_require_exact_length() {
	assert_eq!(base64url::decode_array::<2>("-_8").unwrap(), [251, 255]);
	assert!(base64url::decode_array::<1>("-_8").is_err());
	assert!(base64url::decode_array::<3>("-_8").is_err());
}

#[cfg(feature = "serde")]
#[test]
fn deserialize_requires_a_canonical_string() {
	use serde::de::value::{Error, StrDeserializer};
	let decode =
		|text| base64url::deserialize(StrDeserializer::<Error>::new(text));
	assert_eq!(decode("Zg").unwrap(), b"f");
	assert!(decode("Zg==").is_err());
}
