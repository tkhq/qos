use std::collections::HashSet;

use qos_key_set::{
	CoseKey, KeyId, QuorumKeyId, TypedKeyId as _, alg::Suite, legacy,
};

use super::KeyTableEntry;
use crate::protocol::ProtocolError;

/// The keys of a manifest envelope's key table, each checked against the id
/// it is listed under. An entry is trusted only because the manifest holds
/// its id.
pub(crate) struct KeyTable<'a> {
	keys: Vec<(KeyId, &'a [u8])>,
}

impl<'a> KeyTable<'a> {
	/// Require a sorted table with exactly one matching key per manifest ID.
	/// Only the quorum key can use a legacy P-256 entry.
	///
	/// # Errors
	///
	/// Returns [`ProtocolError::InvalidKeyTable`] if any check fails.
	pub(crate) fn new(
		entries: &'a [KeyTableEntry],
		ids: &[KeyId],
		quorum_key_id: &QuorumKeyId,
	) -> Result<Self, ProtocolError> {
		let mut missing: HashSet<&KeyId> = ids.iter().collect();
		let mut keys = Vec::with_capacity(entries.len());
		let mut previous: Option<String> = None;
		for entry in entries {
			let (id, key) = match entry {
				KeyTableEntry::CoseKey { id, key }
					if id.suite() == Suite::MlDsa87
						&& CoseKey::parse(key, id).is_ok() =>
				{
					(id, key)
				}
				KeyTableEntry::P256LegacyKey { id, key }
					if id == quorum_key_id.key_id()
						&& legacy::quorum_key_p256(quorum_key_id, key)
							.is_ok() =>
				{
					(id, key)
				}
				_ => return Err(ProtocolError::InvalidKeyTable),
			};
			let text = qos_hex::base64url::encode(id.digest());
			if previous.as_ref().is_some_and(|previous| *previous >= text)
				|| !missing.remove(id)
			{
				return Err(ProtocolError::InvalidKeyTable);
			}
			previous = Some(text);
			keys.push((*id, key.as_slice()));
		}
		if !missing.is_empty() {
			return Err(ProtocolError::InvalidKeyTable);
		}
		Ok(Self { keys })
	}

	/// The key that `id` names: an ML-DSA-87 key record, or the 130-byte
	/// legacy P-256 quorum key.
	pub(crate) fn key(&self, id: &KeyId) -> Option<&'a [u8]> {
		self.keys.iter().find(|(key, _)| key == id).map(|(_, key)| *key)
	}
}

#[cfg(test)]
mod tests {
	use qos_key_set::{
		EphemeralKeys, Error, OperatorKeys, QuorumKeyId, VerifyingKey,
		seed::{EphemeralSeed, OperatorSeed, QuorumSeed},
	};
	use serde_json::{Value, json};

	use super::*;

	const SEED_HEX: &str =
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

	fn quorum() -> VerifyingKey<QuorumKeyId> {
		QuorumSeed::from_file_contents(SEED_HEX)
			.and_then(QuorumSeed::verifying_key)
			.unwrap()
	}

	fn cose_entry(record: Vec<u8>, id: KeyId) -> KeyTableEntry {
		KeyTableEntry::CoseKey { id, key: record }
	}

	fn vectors() -> Value {
		serde_json::from_str(include_str!(
			"../../../../../../../qos_key_set/vectors.json"
		))
		.unwrap()
	}

	fn text(value: &Value) -> &str {
		value.as_str().unwrap()
	}

	#[test]
	fn the_key_table_gives_keys_only_through_their_pinned_loaders() {
		let quorum = quorum();
		let auth = EphemeralKeys::from_seed(
			EphemeralSeed::from_file_contents(&format!(
				"eph-seed-v1:{SEED_HEX}"
			))
			.unwrap(),
		)
		.unwrap();
		let operator = OperatorKeys::from_seed(
			OperatorSeed::from_file_contents(&format!("op-seed-v1:{SEED_HEX}"))
				.unwrap(),
		)
		.unwrap();
		let quorum_id = quorum.id();
		let auth_id = auth.auth_key().id();
		let mut entries = [
			cose_entry(quorum.to_cbor(), *quorum_id.key_id()),
			cose_entry(auth.auth_key().to_cbor(), *auth_id.key_id()),
		];
		entries.sort_by_key(|entry| match entry {
			KeyTableEntry::CoseKey { id, .. }
			| KeyTableEntry::P256LegacyKey { id, .. } => {
				qos_hex::base64url::encode(id.digest())
			}
		});
		let ids = [*quorum_id.key_id(), *auth_id.key_id()];
		let table = KeyTable::new(&entries, &ids, &quorum_id).unwrap();
		let key = table.key(quorum_id.key_id()).unwrap();
		assert_eq!(VerifyingKey::from_pinned(&quorum_id, key).unwrap(), quorum);
		assert_eq!(
			&VerifyingKey::from_pinned(
				&auth_id,
				table.key(auth_id.key_id()).unwrap()
			)
			.unwrap(),
			auth.auth_key()
		);
		assert_eq!(table.key(operator.auth_key().id().key_id()), None);
		assert_eq!(
			legacy::quorum_key_p256(&quorum_id, key).err(),
			Some(Error::WrongSuite)
		);
	}

	#[test]
	fn the_spec_key_table_loads_in_any_json_layout_and_each_malformed_table_is_refused()
	 {
		let v: &Value = &serde_json::from_str(include_str!(concat!(
			env!("CARGO_MANIFEST_DIR"),
			"/tests/vectors/key_table.json"
		)))
		.unwrap();
		let load = |case: &Value, table: &str| {
			let ids: Vec<KeyId> = case["ids"]
				.as_array()
				.unwrap()
				.iter()
				.map(|id| KeyId::from_text(text(id)).unwrap())
				.collect();
			let quorum = QuorumKeyId::try_from(
				KeyId::from_text(text(&case["quorum_key_id"])).unwrap(),
			)
			.unwrap();
			let entries: Vec<KeyTableEntry> =
				serde_json::from_str(table).map_err(|_| ())?;
			KeyTable::new(&entries, &ids, &quorum).map_err(|_| ())?;
			Ok::<_, ()>((entries, ids, quorum))
		};
		let entries: Value = serde_json::from_str(text(&v["table"])).unwrap();
		let reordered: Vec<String> = entries
			.as_array()
			.unwrap()
			.iter()
			.map(|e| {
				format!(
					r#"{{ "type": {}, "key": {}, "id": {{ "type": {}, "id": {} }} }}"#,
					e["type"], e["key"], e["id"]["type"], e["id"]["id"]
				)
			})
			.collect();
		for layout in [
			serde_json::to_string_pretty(&entries).unwrap(),
			format!("[\n  {}\n]\n", reordered.join(",\n  ")),
		] {
			load(v, &layout).unwrap();
		}
		let (table_entries, ids, quorum_id) =
			load(v, text(&v["table"])).unwrap();
		let table = KeyTable::new(&table_entries, &ids, &quorum_id).unwrap();
		let p256 = legacy::quorum_key_p256(
			&quorum_id,
			table.key(quorum_id.key_id()).unwrap(),
		)
		.unwrap();
		assert_eq!(
			p256.to_bytes(),
			qos_hex::decode(text(&vectors()["p256_key_id"]["public_key"]))
				.unwrap()
		);
		let quorum = quorum();
		let ml_dsa = quorum.id();
		assert_eq!(
			VerifyingKey::from_pinned(
				&ml_dsa,
				table.key(ml_dsa.key_id()).unwrap()
			)
			.unwrap(),
			quorum
		);
		let e = &entries[0];
		for entry in [
			json!([e["id"], e["key"], e["type"]]),
			json!({"id": [e["id"]["id"], e["id"]["type"]], "key": e["key"], "type": e["type"]}),
		] {
			let mut table = entries.clone();
			table[0] = entry;
			assert!(load(v, &table.to_string()).is_err());
		}
		for reject in v["rejects"].as_array().unwrap() {
			assert!(
				load(reject, text(&reject["table"])).is_err(),
				"{}",
				reject["reason"]
			);
		}
	}
}
