use crate::{
	CoseKey, Error, KeyId, QuorumKeyId, TypedKeyId, alg::Suite, base64url,
};
use serde::{
	Deserialize,
	de::{Deserializer, Visitor},
};
use std::collections::HashSet;

/// The keys a manifest names by id: a JSON array of typed entries, each
/// key once, sorted by id text. An entry is a `coseKey` (a key record) or,
/// for a legacy P-256 quorum key id only, a `p256LegacyKey` (the 130-byte
/// `qos_p256` public key). An entry is trusted only because the id computed
/// from its key is one the approved manifest holds.
#[derive(Debug)]
pub struct KeyTable {
	keys: Vec<(KeyId, Vec<u8>)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryJson {
	id: Object<KeyIdNodeJson>,
	key: String,
	#[serde(rename = "type")]
	kind: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyIdNodeJson {
	id: String,
	#[serde(rename = "type")]
	kind: String,
}

impl KeyTable {
	/// Load the key table of a manifest that holds exactly `ids`, with
	/// `quorum_key_id` as its `namespace.quorumKeyId`.
	///
	/// # Errors
	///
	/// Returns the errors of [`CoseKey::parse`] for a `coseKey` key that is
	/// not a strict key record or does not hash to its id, and
	/// [`Error::KeyTable`] for input that is not a JSON array of entry
	/// objects and for any other malformed, unsorted, duplicate, missing or
	/// unexpected entry.
	pub fn from_json(
		json: &[u8],
		ids: &[KeyId],
		quorum_key_id: &QuorumKeyId,
	) -> Result<Self, Error> {
		let parsed: Vec<Object<EntryJson>> =
			qos_json::from_slice(json).map_err(|_| Error::KeyTable)?;
		let mut missing: HashSet<&KeyId> = ids.iter().collect();
		let mut keys: Vec<(KeyId, Vec<u8>)> = Vec::with_capacity(parsed.len());
		let mut previous: Option<String> = None;
		for Object(entry) in parsed {
			let Object(node) = entry.id;
			let suite = Suite::from_json_node_type(&node.kind)
				.ok_or(Error::KeyTable)?;
			let id = KeyId::from_text(&node.id).map_err(|_| Error::KeyTable)?;
			if id.suite() != suite
				|| previous
					.as_ref()
					.is_some_and(|previous| *previous >= node.id)
				|| !missing.remove(&id)
			{
				return Err(Error::KeyTable);
			}
			previous = Some(node.id);
			let key =
				base64url::decode(&entry.key).map_err(|_| Error::KeyTable)?;
			match (entry.kind.as_str(), suite) {
				("coseKey", Suite::MlDsa87) => {
					CoseKey::parse(&key, &id)?;
				}
				("p256LegacyKey", Suite::P256Legacy)
					if id == *quorum_key_id.key_id()
						&& crate::legacy::quorum_key_p256(
							quorum_key_id,
							&key,
						)
						.is_ok() => {}
				_ => return Err(Error::KeyTable),
			}
			keys.push((id, key));
		}
		if !missing.is_empty() {
			return Err(Error::KeyTable);
		}
		Ok(Self { keys })
	}

	/// The key that `id` names: a key record for [`crate::quorum_key`],
	/// [`crate::operator_key`] and [`crate::attested_ephemeral`], or the
	/// 130-byte legacy key for [`crate::legacy::quorum_key_p256`].
	#[must_use]
	pub fn key(&self, id: &KeyId) -> Option<&[u8]> {
		self.keys
			.iter()
			.find(|(key, _)| key == id)
			.map(|(_, key)| key.as_slice())
	}
}

/// A struct deserialized only from a JSON object. Serde also accepts a struct
/// from an array of its values in declaration order, a second wire shape
/// that the key table does not allow.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
	fn deserialize<D: Deserializer<'de>>(
		deserializer: D,
	) -> Result<Self, D::Error> {
		T::deserialize(MapOnly(deserializer)).map(Self)
	}
}

struct MapOnly<D>(D);

impl<'de, D: Deserializer<'de>> Deserializer<'de> for MapOnly<D> {
	type Error = D::Error;

	fn deserialize_any<V: Visitor<'de>>(
		self,
		visitor: V,
	) -> Result<V::Value, D::Error> {
		self.0.deserialize_any(visitor)
	}

	fn deserialize_struct<V: Visitor<'de>>(
		self,
		_name: &'static str,
		_fields: &'static [&'static str],
		visitor: V,
	) -> Result<V::Value, D::Error> {
		self.0.deserialize_map(visitor)
	}

	serde::forward_to_deserialize_any! {
		bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
		bytes byte_buf option unit unit_struct newtype_struct seq tuple
		tuple_struct map enum identifier ignored_any
	}
}
