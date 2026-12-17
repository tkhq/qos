//! HPKE public API.
#![cfg(feature = "hpke")]

use qos_crypto::hpke::DecapsulationKey;

#[test]
fn decapsulation_key_debug_is_redacted() {
	let recipient = DecapsulationKey::generate().unwrap();
	assert_eq!(format!("{recipient:?}"), "DecapsulationKey(..)");
}
