//! HPKE public API.
#![cfg(feature = "hpke")]

use qos_crypto::hpke::{DecapsulationKey, EncapsulationKey, SealedMessage};

#[test]
fn recipient_and_message_round_trip() {
	let recipient = DecapsulationKey::generate().unwrap();
	let key = recipient.public_key();
	let loaded = EncapsulationKey::from_bytes(key.as_bytes()).unwrap();
	assert_eq!(
		loaded.sha256_fingerprint(),
		qos_crypto::sha_256(key.as_bytes())
	);
	assert!(EncapsulationKey::from_bytes(&[]).is_err());
	let sealed = loaded.seal(b"context", b"binding", b"message").unwrap();
	let received =
		SealedMessage::from_parts(sealed.enc(), sealed.ciphertext()).unwrap();
	let plaintext = recipient.open(b"context", b"binding", &received).unwrap();
	assert_eq!(plaintext.as_slice(), b"message");
	assert!(recipient.open(b"context", b"other", &received).is_err());
}
