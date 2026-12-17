use super::{DecapsulationKey, EncapsulationKey, Error, SealedMessage};
use ::hpke::rand_core::{TryCryptoRng, TryRng};
use std::convert::Infallible;
#[path = "../../tests/vectors/mod.rs"]
mod vectors;
use vectors::{hex, kat};

// From <https://github.com/hpkewg/hpke-pq/blob/11b5b9541e9976fc9ce25902011d20dacc089066/test-vectors.json>.
#[test]
fn hpke_matches_the_draft_ietf_hpke_pq_vector() {
	for test in kat("hpke_mlkem1024_p384") {
		let key = DecapsulationKey::from_seed(
			&hex(&test["skRm"]).try_into().unwrap(),
		)
		.unwrap();
		let public_key = hex(&test["pkRm"]);
		assert_eq!(key.public_key().to_bytes().as_slice(), public_key);

		let mut rng = FixedRng(hex(&test["ikmE"]).into_iter());
		let info = hex(&test["info"]);
		let aad = hex(&test["aad"]);
		let plaintext = hex(&test["pt"]);

		let sealed = EncapsulationKey::from_bytes(&public_key)
			.unwrap()
			.seal_with_rng(&info, &aad, &plaintext, &mut rng)
			.unwrap();
		let enc = sealed.enc();
		let ciphertext = sealed.ciphertext();
		assert_eq!(enc, hex(&test["enc"]));
		assert_eq!(ciphertext, hex(&test["ct"]));
		let received =
			SealedMessage::from_parts(enc, ciphertext.to_vec()).unwrap();
		let opened = key.open(&info, &aad, &received).unwrap();
		assert_eq!(opened.as_slice(), plaintext);
		for (field, enc, info, aad, ciphertext) in [
			("enc", &enc[1..], &info[..], &aad[..], ciphertext),
			("info", enc, &info[1..], &aad, ciphertext),
			("aad", enc, &info, &aad[1..], ciphertext),
			("ciphertext", enc, &info, &aad, &ciphertext[1..]),
		] {
			assert_eq!(
				SealedMessage::from_parts(enc, ciphertext.to_vec())
					.and_then(|message| key.open(info, aad, &message)),
				Err(Error::Decryption),
				"truncated {field}"
			);
		}

		let other = DecapsulationKey::generate().unwrap();
		assert_eq!(other.open(&info, &aad, &sealed), Err(Error::Decryption));
	}
}

struct FixedRng(std::vec::IntoIter<u8>);

impl TryRng for FixedRng {
	type Error = Infallible;

	fn try_next_u32(&mut self) -> Result<u32, Infallible> {
		unimplemented!()
	}

	fn try_next_u64(&mut self) -> Result<u64, Infallible> {
		unimplemented!()
	}

	fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
		dst.fill_with(|| self.0.next().unwrap());
		Ok(())
	}
}

impl TryCryptoRng for FixedRng {}
