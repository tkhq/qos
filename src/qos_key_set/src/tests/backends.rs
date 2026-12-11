//! Backend behaviour: ML-DSA-87 signing and ML-KEM-1024+P-384 HPKE.

use crate::{
	CoseKey, Error,
	alg::KeySuite,
	hpke::{self, DecapsulationKey, ENC_LEN},
	ml_dsa::SigningKey,
};

#[test]
fn hpke_opens_only_an_unchanged_envelope_with_the_same_info_and_aad() {
	let key = DecapsulationKey::generate().unwrap();
	let (enc, ciphertext) =
		hpke::seal(&key.public_key(), b"info", b"aad", b"secret").unwrap();
	assert_eq!(ciphertext.len(), b"secret".len() + 16);
	assert_eq!(
		key.open(&enc, b"info", b"aad", &ciphertext).unwrap().as_slice(),
		b"secret"
	);
	let flip = |bytes: &[u8], i: usize| {
		let mut bytes = bytes.to_vec();
		bytes[i] ^= 1;
		bytes
	};
	let ml_kem_flipped = flip(&enc, 0);
	let off_curve = flip(&enc, ENC_LEN - 1);
	let ciphertext_flipped = flip(&ciphertext, 0);
	let other = DecapsulationKey::generate().unwrap();
	for (reason, key, enc, info, aad, ciphertext) in [
		(
			"wrong info",
			&key,
			&enc[..],
			&b"infx"[..],
			&b"aad"[..],
			&ciphertext[..],
		),
		("wrong aad", &key, &enc, b"info", b"aax", &ciphertext),
		("truncated enc", &key, &enc[1..], b"info", b"aad", &ciphertext),
		(
			"ML-KEM bit flip",
			&key,
			&ml_kem_flipped,
			b"info",
			b"aad",
			&ciphertext,
		),
		("P-384 off curve", &key, &off_curve, b"info", b"aad", &ciphertext),
		(
			"ciphertext bit flip",
			&key,
			&enc,
			b"info",
			b"aad",
			&ciphertext_flipped,
		),
		("truncated ciphertext", &key, &enc, b"info", b"aad", &ciphertext[1..]),
		("other key", &other, &enc, b"info", b"aad", &ciphertext),
	] {
		assert_eq!(
			key.open(enc, info, aad, ciphertext),
			Err(Error::Decryption),
			"{reason}"
		);
	}
}

#[test]
fn hpke_refuses_to_seal_to_a_truncated_off_curve_or_ml_dsa_public_key() {
	let public = DecapsulationKey::generate().unwrap().public_key();
	let mut off_curve = public.public_key().to_vec();
	*off_curve.last_mut().unwrap() ^= 1;
	for bad in [&public.public_key()[1..], &off_curve] {
		let key = CoseKey::new(KeySuite::MlKem1024P384Hpke, bad.to_vec());
		assert_eq!(hpke::seal(&key, b"", b"", b""), Err(Error::PublicKey));
	}
	let ml_dsa = SigningKey::from_xi(&[7; 32]).unwrap().public_key();
	assert_eq!(hpke::seal(&ml_dsa, b"", b"", b""), Err(Error::PublicKey));
}
