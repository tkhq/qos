use serde::de::{Deserialize, Deserializer, Visitor};

/// A struct deserialized only from a JSON object. Serde also accepts a struct
/// from an array of its values in declaration order, a second wire shape
/// that no format here allows.
pub(crate) struct Object<T>(pub(crate) T);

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
