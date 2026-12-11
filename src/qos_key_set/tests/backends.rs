//! Backend behaviour: ML-DSA-87 signing and ML-KEM-1024 HPKE.

use qos_key_set::{
	Error,
	hpke::{self, DecapsulationKey},
	ml_dsa::{self, SigningKey},
};

#[test]
fn hedged_signatures_differ_and_each_verifies_only_its_message() {
	let key = SigningKey::from_xi(&[7; 32]).unwrap();
	let (a, b) = (key.sign(b"message").unwrap(), key.sign(b"message").unwrap());
	assert_ne!(a, b);
	for sig in [&a[..], &b[..]] {
		ml_dsa::verify(&key.public_key(), b"message", sig).unwrap();
		assert_eq!(
			ml_dsa::verify(&key.public_key(), b"messagf", sig),
			Err(Error::Signature)
		);
	}
	let other = SigningKey::from_xi(&[8; 32]).unwrap().public_key();
	assert_eq!(
		ml_dsa::verify(&other, b"message", &a[..]),
		Err(Error::Signature)
	);
}

#[test]
fn hpke_opens_only_with_the_same_info_and_aad() {
	let key = DecapsulationKey::generate().unwrap();
	let (enc, ciphertext) =
		hpke::seal(&key.public_key(), b"info", b"aad", b"secret").unwrap();
	assert_eq!(ciphertext.len(), b"secret".len() + 16);
	assert_eq!(
		key.open(&enc, b"info", b"aad", &ciphertext).unwrap().as_slice(),
		b"secret"
	);
	assert_eq!(
		key.open(&enc, b"infx", b"aad", &ciphertext),
		Err(Error::Decryption)
	);
	assert_eq!(
		key.open(&enc, b"info", b"aax", &ciphertext),
		Err(Error::Decryption)
	);
	assert_eq!(
		key.open(&enc, b"info", b"aad", &ciphertext[1..]),
		Err(Error::Decryption)
	);
	assert_eq!(
		key.open(&enc[1..], b"info", b"aad", &ciphertext),
		Err(Error::Decryption)
	);
	let other = DecapsulationKey::generate().unwrap();
	assert_eq!(
		other.open(&enc, b"info", b"aad", &ciphertext),
		Err(Error::Decryption)
	);
}

#[test]
fn keys_of_one_suite_are_refused_by_the_other_backend() {
	let signing = SigningKey::from_xi(&[7; 32]).unwrap();
	let kem = DecapsulationKey::generate().unwrap();
	assert_eq!(
		hpke::seal(&signing.public_key(), b"", b"", b""),
		Err(Error::WrongSuite)
	);
	assert_eq!(
		ml_dsa::verify(&kem.public_key(), b"", &signing.sign(b"").unwrap()[..]),
		Err(Error::WrongSuite)
	);
}
