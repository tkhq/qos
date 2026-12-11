#![no_main]

use libfuzzer_sys::fuzz_target;
use qos_key_set::{
	CoseKey, Envelope, EphemeralKeyIds, KeyId, Signature, SignedTarget,
};
use std::sync::LazyLock;

static PINNED: LazyLock<KeyId> = LazyLock::new(|| {
	KeyId::from_text("ml-dsa-87:ZpCJiQy077mFikf9E3CspJ6-cpe70tj28CF9styi7O8")
		.unwrap()
});

// Every public parser of untrusted CBOR: none may panic, and each record it
// accepts must encode back to the same bytes.
fuzz_target!(|data: &[u8]| {
	if let Ok(id) = KeyId::from_cbor(data) {
		assert_eq!(id.to_cbor(), data);
	}
	if let Ok(ids) = EphemeralKeyIds::from_cbor(data) {
		assert_eq!(ids.to_cbor(), data);
	}
	if let Ok(envelope) = Envelope::from_cbor(data) {
		assert_eq!(envelope.to_cbor(), data);
	}
	if let Ok(signature) = Signature::from_cbor(data) {
		assert_eq!(signature.to_cbor(), data);
	}
	if let Ok(target) = SignedTarget::from_cbor(data) {
		assert_eq!(target.to_cbor(), data);
	}
	if let Ok(key) = CoseKey::parse(data, &PINNED) {
		assert_eq!(key.to_cbor(), data);
	}
});
