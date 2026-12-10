use crate::{
	Error, Jwk, KeyId, VerifyingKey, jwk::JwkJson, key_id::TypedKeyId,
	object::Object, role::SigningRole,
};
use std::collections::BTreeSet;

/// The keys a manifest names by id: a JSON array of JWKs, each
/// key once, sorted by id. An entry is trusted only because its id is one the
/// caller already trusts.
#[derive(Debug)]
pub struct KeyTable {
	keys: Vec<(KeyId, Jwk)>,
}

impl KeyTable {
	/// Load a key table for a manifest that refers to exactly the ids
	/// `referenced`.
	///
	/// # Errors
	///
	/// Returns [`Error::PublicKey`] for an entry that is not a strict JWK and
	/// [`Error::KeyTable`] for a table that is not an array of JWKs, is not in
	/// QOS canonical JSON, has a duplicate or unsorted entry, has an entry no id
	/// in `referenced` names, or lacks a key for one of them.
	pub fn from_json(json: &[u8], referenced: &[KeyId]) -> Result<Self, Error> {
		let parsed: Vec<Object<JwkJson>> =
			qos_json::from_slice(json).map_err(|_| Error::KeyTable)?;
		let mut canonical = String::from("[");
		let keys = parsed
			.into_iter()
			.enumerate()
			.map(|(index, Object(entry))| {
				let jwk = Jwk::try_from(entry)?;
				let (json, id) = jwk.to_json_with_id();
				if index > 0 {
					canonical.push(',');
				}
				canonical.push_str(&json);
				Ok((id, jwk))
			})
			.collect::<Result<Vec<_>, Error>>()?;
		canonical.push(']');
		let referenced: BTreeSet<String> =
			referenced.iter().map(ToString::to_string).collect();
		if canonical.as_bytes() != json
			|| !keys.iter().map(|(id, _)| id.to_string()).eq(referenced)
		{
			return Err(Error::KeyTable);
		}
		Ok(Self { keys })
	}

	/// The signing key `id` names, typed by its role.
	///
	/// # Errors
	///
	/// Returns [`Error::KeyTable`] if the table has no key with that id.
	pub fn verifying_key<R: SigningRole>(
		&self,
		id: &R::Id,
	) -> Result<VerifyingKey<R>, Error> {
		self.keys
			.iter()
			.find(|(key, _)| key == id.key_id())
			.map(|(_, jwk)| VerifyingKey::new(jwk.clone(), *id))
			.ok_or(Error::KeyTable)
	}
}
