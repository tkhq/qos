use serde_json::Value;
use std::sync::LazyLock;

pub fn hex(value: &Value) -> Vec<u8> {
	qos_encoding::hex::decode(value.as_str().unwrap()).unwrap()
}

pub fn kat(name: &str) -> &'static [Value] {
	static ALL: LazyLock<Value> = LazyLock::new(|| {
		serde_json::from_str(include_str!("kat.json")).unwrap()
	});
	ALL[name]["tests"].as_array().unwrap()
}
