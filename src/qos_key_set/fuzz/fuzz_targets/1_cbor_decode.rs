#![no_main]

use libfuzzer_sys::fuzz_target;

// The decoder accepts only input that is already deterministic, so anything
// it accepts must encode back to the same bytes.
fuzz_target!(|data: &[u8]| {
	if let Some(encoded) = qos_key_set::cbor_reencode(data) {
		assert_eq!(encoded, data);
	}
});
