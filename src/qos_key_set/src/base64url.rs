//! Strict base64url without padding (RFC 4648 section 5).
//!
//! Use [`deserialize`] as a serde adapter on byte fields of `qos_json`
//! objects: `#[serde(deserialize_with = "qos_key_set::base64url::deserialize")]`.

use crate::Error;
use core::fmt;
use serde::{Deserializer, Serializer, de};

/// Encode bytes as base64url without padding.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
	let mut out = String::with_capacity(encoded_len(bytes.len()));
	encode_into(&mut out, bytes);
	out
}

pub(crate) const fn encoded_len(len: usize) -> usize {
	len.div_ceil(3).saturating_mul(4)
}

fn encode_sextet(v: u8) -> char {
	char::from(match v & 63 {
		v @ 0..=25 => b'A'.wrapping_add(v),
		v @ 26..=51 => b'a'.wrapping_add(v).wrapping_sub(26),
		v @ 52..=61 => b'0'.wrapping_add(v).wrapping_sub(52),
		62 => b'-',
		_ => b'_',
	})
}

fn decode_sextet(c: u8) -> Result<u8, Error> {
	match c {
		b'A'..=b'Z' => Ok(c.wrapping_sub(b'A')),
		b'a'..=b'z' => Ok(c.wrapping_sub(b'a').wrapping_add(26)),
		b'0'..=b'9' => Ok(c.wrapping_sub(b'0').wrapping_add(52)),
		b'-' => Ok(62),
		b'_' => Ok(63),
		_ => Err(Error::Base64Url),
	}
}

pub(crate) fn encode_into(out: &mut String, bytes: &[u8]) {
	let (chunks, rest) = bytes.as_chunks::<3>();
	for &[a, b, c] in chunks {
		out.extend(
			[a >> 2, a << 4 | b >> 4, b << 2 | c >> 6, c].map(encode_sextet),
		);
	}
	match *rest {
		[a] => out.extend([a >> 2, a << 4].map(encode_sextet)),
		[a, b] => {
			out.extend([a >> 2, a << 4 | b >> 4, b << 2].map(encode_sextet));
		}
		_ => {}
	}
}

/// Decode base64url without padding.
///
/// # Errors
///
/// Returns [`Error::Base64Url`] for padding, a character outside the
/// alphabet, an impossible length or non-zero trailing bits, so every byte
/// string has exactly one accepted text form.
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
	let (chunks, rest) = text.as_bytes().as_chunks::<4>();
	let mut out = Vec::with_capacity(
		(text.len() / 4).saturating_mul(3).saturating_add(2),
	);
	for &[a, b, c, d] in chunks {
		let [a, b, c, d] = [
			decode_sextet(a)?,
			decode_sextet(b)?,
			decode_sextet(c)?,
			decode_sextet(d)?,
		];
		out.extend_from_slice(&[a << 2 | b >> 4, b << 4 | c >> 2, c << 6 | d]);
	}
	match *rest {
		[] => {}
		[a, b] => {
			let [a, b] = [decode_sextet(a)?, decode_sextet(b)?];
			if b & 0x0f != 0 {
				return Err(Error::Base64Url);
			}
			out.push(a << 2 | b >> 4);
		}
		[a, b, c] => {
			let [a, b, c] =
				[decode_sextet(a)?, decode_sextet(b)?, decode_sextet(c)?];
			if c & 0x03 != 0 {
				return Err(Error::Base64Url);
			}
			out.extend_from_slice(&[a << 2 | b >> 4, b << 4 | c >> 2]);
		}
		_ => return Err(Error::Base64Url),
	}
	Ok(out)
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
