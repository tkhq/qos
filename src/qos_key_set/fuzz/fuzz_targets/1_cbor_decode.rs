#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
	if let Some(encoded) = qos_key_set::cbor_reencode(data) {
		assert_eq!(encoded, data);
	}
});
