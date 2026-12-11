//! Backend behaviour: ML-DSA-87 signing and ML-KEM-1024 HPKE.

use qos_key_set::{
	Error,
	hpke::{self, DecapsulationKey},
	ml_dsa::{self, SigningKey},
};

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
