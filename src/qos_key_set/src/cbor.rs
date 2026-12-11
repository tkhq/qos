//! The strict deterministic CBOR profile (RFC 8949 section 4.2.1): an
//! encoder and a decoder that accepts only the exact types that are
//! used by QOS, and only input already in deterministic form. The goal is to
//! strictly support QOS usage and be easy to audit.

use crate::Error;

const MAX_DEPTH: usize = 16;

/// A decoded or to-be-encoded CBOR data item of the profile.
#[derive(PartialEq)]
pub(crate) enum Value<'a> {
	Uint(u64),
	/// The negative integer `-1 - n`.
	Nint(u64),
	Bytes(&'a [u8]),
	Text(&'a str),
	Array(Vec<Value<'a>>),
	Map(Vec<(Value<'a>, Value<'a>)>),
	Tag(u64, Box<Value<'a>>),
	Bool(bool),
	Null,
}

type Entry<'a> = (Value<'a>, Value<'a>);

impl<'a> Value<'a> {
	pub(crate) fn int(value: i64) -> Self {
		match u64::try_from(value) {
			Ok(n) => Self::Uint(n),
			Err(_) => Self::Nint(value.unsigned_abs().wrapping_sub(1)),
		}
	}

	pub(crate) fn as_int(&self) -> Option<i64> {
		match *self {
			Self::Uint(n) => i64::try_from(n).ok(),
			Self::Nint(n) => i64::try_from(n).ok().map(|n| !n),
			_ => None,
		}
	}

	pub(crate) fn as_bytes(&self) -> Option<&[u8]> {
		match self {
			Self::Bytes(bytes) => Some(bytes),
			_ => None,
		}
	}

	pub(crate) fn as_array<const N: usize>(&self) -> Option<&[Self; N]> {
		match self {
			Self::Array(items) => items.as_slice().try_into().ok(),
			_ => None,
		}
	}

	pub(crate) fn as_byte_array<const N: usize>(&self) -> Option<[u8; N]> {
		self.as_bytes()?.try_into().ok()
	}

	fn values<'v, const N: usize>(
		entries: &'v [Entry<'a>],
		labels: impl IntoIterator<Item = i64>,
	) -> Option<[&'v Self; N]> {
		let entries: &[Entry<'a>; N] = entries.try_into().ok()?;
		let mut out = [&Self::Null; N];
		for ((slot, (key, value)), label) in
			out.iter_mut().zip(entries).zip(labels)
		{
			if key.as_int() != Some(label) {
				return None;
			}
			*slot = value;
		}
		Some(out)
	}

	/// The values of a map whose keys are exactly `labels`, given in
	/// deterministic order.
	pub(crate) fn fields<const N: usize>(
		&self,
		labels: [i64; N],
	) -> Option<[&Self; N]> {
		let Self::Map(entries) = self else { return None };
		Self::values(entries, labels)
	}

	fn type_and_entries(
		&self,
	) -> Result<(crate::ObjectType, &[Entry<'a>]), Error> {
		match self {
			Self::Map(entries) => match entries.split_first() {
				Some(((Self::Uint(0), Self::Uint(ty)), rest)) => {
					Ok((crate::ObjectType::try_from(*ty)?, rest))
				}
				_ => Err(Error::Schema),
			},
			_ => Err(Error::Schema),
		}
	}

	/// The type at label 0 of a typed map.
	pub(crate) fn object_type(&self) -> Result<crate::ObjectType, Error> {
		self.type_and_entries().map(|(ty, _)| ty)
	}

	/// The values of a typed map: label 0 holds `ty` and labels 1 to N hold
	/// the members.
	pub(crate) fn typed<const N: usize>(
		&self,
		ty: crate::ObjectType,
	) -> Result<[&Self; N], Error> {
		let (found, rest) = self.type_and_entries()?;
		if found != ty {
			return Err(Error::Schema);
		}
		Self::values(rest, 1..).ok_or(Error::Schema)
	}

	/// A typed map with label 0 holding `ty` and labels 1 to N holding
	/// `members`.
	pub(crate) fn record<const N: usize>(
		ty: crate::ObjectType,
		members: [Self; N],
	) -> Self {
		let mut entries = Vec::with_capacity(N.saturating_add(1));
		entries.push((Self::Uint(0), Self::Uint(ty as u64)));
		entries.extend((1..).map(Self::Uint).zip(members));
		Self::Map(entries)
	}

	pub(crate) fn encode(&self) -> Vec<u8> {
		let mut out = Vec::new();
		self.encode_into(&mut out);
		out
	}

	fn encode_into(&self, out: &mut Vec<u8>) {
		match self {
			Self::Uint(n) => head(out, 0, *n),
			Self::Nint(n) => head(out, 1, *n),
			Self::Bytes(bytes) => {
				head(out, 2, len(bytes.len()));
				out.extend_from_slice(bytes);
			}
			Self::Text(text) => {
				head(out, 3, len(text.len()));
				out.extend_from_slice(text.as_bytes());
			}
			Self::Array(items) => {
				head(out, 4, len(items.len()));
				for item in items {
					item.encode_into(out);
				}
			}
			Self::Map(entries) => {
				let mut encoded: Vec<(Vec<u8>, &Self)> = entries
					.iter()
					.map(|(key, value)| (key.encode(), value))
					.collect();
				encoded.sort_by(|a, b| a.0.cmp(&b.0));
				head(out, 5, len(encoded.len()));
				for (key, value) in encoded {
					out.extend_from_slice(&key);
					value.encode_into(out);
				}
			}
			Self::Tag(tag, item) => {
				head(out, 6, *tag);
				item.encode_into(out);
			}
			Self::Bool(false) => out.push(0xf4),
			Self::Bool(true) => out.push(0xf5),
			Self::Null => out.push(0xf6),
		}
	}
}

fn len(n: usize) -> u64 {
	u64::try_from(n).unwrap_or(u64::MAX)
}

fn head(out: &mut Vec<u8>, major: u8, arg: u64) {
	let major = major << 5;
	match (u8::try_from(arg), u16::try_from(arg), u32::try_from(arg)) {
		(Ok(n), _, _) if n < 24 => out.push(major | n),
		(Ok(n), _, _) => out.extend_from_slice(&[major | 0x18, n]),
		(_, Ok(n), _) => {
			out.push(major | 0x19);
			out.extend_from_slice(&n.to_be_bytes());
		}
		(_, _, Ok(n)) => {
			out.push(major | 0x1a);
			out.extend_from_slice(&n.to_be_bytes());
		}
		_ => {
			out.push(major | 0x1b);
			out.extend_from_slice(&arg.to_be_bytes());
		}
	}
}

/// Decode exactly one data item that is already in deterministic form.
pub(crate) fn decode(bytes: &[u8]) -> Result<Value<'_>, Error> {
	let mut reader = Reader { rest: bytes };
	let value = reader.item(0)?;
	if reader.rest.is_empty() { Ok(value) } else { Err(Error::Cbor) }
}

struct Reader<'a> {
	rest: &'a [u8],
}

impl<'a> Reader<'a> {
	fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
		let (taken, rest) = self.rest.split_at_checked(n).ok_or(Error::Cbor)?;
		self.rest = rest;
		Ok(taken)
	}

	fn byte(&mut self) -> Result<u8, Error> {
		let (&first, rest) = self.rest.split_first().ok_or(Error::Cbor)?;
		self.rest = rest;
		Ok(first)
	}

	fn argument(&mut self, info: u8) -> Result<u64, Error> {
		let (value, min) = match info {
			0..=23 => return Ok(u64::from(info)),
			24 => (u64::from(self.byte()?), 24),
			25 => (u64::from(u16::from_be_bytes(self.array()?)), 0x100),
			26 => (u64::from(u32::from_be_bytes(self.array()?)), 0x1_0000),
			27 => (u64::from_be_bytes(self.array()?), 0x1_0000_0000),
			_ => return Err(Error::Cbor),
		};
		if value < min {
			return Err(Error::Cbor);
		}
		Ok(value)
	}

	fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
		let (bytes, rest) =
			self.rest.split_first_chunk::<N>().ok_or(Error::Cbor)?;
		self.rest = rest;
		Ok(*bytes)
	}

	fn length(&mut self, info: u8) -> Result<usize, Error> {
		let n =
			usize::try_from(self.argument(info)?).map_err(|_| Error::Cbor)?;
		if n > self.rest.len() {
			return Err(Error::Cbor);
		}
		Ok(n)
	}

	fn item(&mut self, depth: usize) -> Result<Value<'a>, Error> {
		let initial = self.byte()?;
		let info = initial & 0x1f;
		match initial >> 5 {
			0 => self.argument(info).map(Value::Uint),
			1 => {
				let n = self.argument(info)?;
				if i64::try_from(n).is_err() {
					return Err(Error::Cbor);
				}
				Ok(Value::Nint(n))
			}
			2 => {
				let n = self.length(info)?;
				self.take(n).map(Value::Bytes)
			}
			3 => {
				let n = self.length(info)?;
				core::str::from_utf8(self.take(n)?)
					.map(Value::Text)
					.map_err(|_| Error::Cbor)
			}
			4 => {
				let depth = nested(depth)?;
				let n = self.length(info)?;
				let mut items = Vec::new();
				for _ in 0..n {
					items.push(self.item(depth)?);
				}
				Ok(Value::Array(items))
			}
			5 => {
				let depth = nested(depth)?;
				let n = self.length(info)?;
				let mut entries = Vec::new();
				let mut previous: Option<&[u8]> = None;
				for _ in 0..n {
					let start = self.rest;
					let key = self.item(depth)?;
					let used = start.len().saturating_sub(self.rest.len());
					let encoded = start.get(..used).ok_or(Error::Cbor)?;
					if previous.is_some_and(|previous| previous >= encoded) {
						return Err(Error::Cbor);
					}
					previous = Some(encoded);
					entries.push((key, self.item(depth)?));
				}
				Ok(Value::Map(entries))
			}
			6 => {
				let depth = nested(depth)?;
				let tag = self.argument(info)?;
				Ok(Value::Tag(tag, Box::new(self.item(depth)?)))
			}
			_ => match info {
				20 => Ok(Value::Bool(false)),
				21 => Ok(Value::Bool(true)),
				22 => Ok(Value::Null),
				_ => Err(Error::Cbor),
			},
		}
	}
}

fn nested(depth: usize) -> Result<usize, Error> {
	let depth = depth.saturating_add(1);
	if depth > MAX_DEPTH { Err(Error::Cbor) } else { Ok(depth) }
}
