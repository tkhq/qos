//! Tests that need the crate's internal backends: known-answer vectors,
//! derivation and key scheme vectors in vectors.json.

mod backends;
mod derivation;
mod kat;
mod spec_vectors;

use serde_json::Value;

pub(super) fn vectors() -> Value {
	serde_json::from_str(include_str!("../../vectors.json")).unwrap()
}

pub(super) fn hex(value: &Value) -> Vec<u8> {
	qos_hex::decode(value.as_str().unwrap()).unwrap()
}
