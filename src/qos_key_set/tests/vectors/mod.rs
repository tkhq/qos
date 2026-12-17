use serde_json::Value;
use std::sync::LazyLock;

pub static VECTORS: LazyLock<Value> = LazyLock::new(|| {
	serde_json::from_str(include_str!("../../vectors.json")).unwrap()
});

pub fn hex(value: &Value) -> Vec<u8> {
	qos_hex::decode(value.as_str().unwrap()).unwrap()
}
