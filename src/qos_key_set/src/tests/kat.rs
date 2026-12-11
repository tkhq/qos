//! Known-answer vectors from NIST ACVP, Wycheproof and draft-ietf-hpke-pq.

use super::hex;
use crate::{
	CoseKey, Error, KeyId,
	hpke::{self, DecapsulationKey},
	ml_dsa::{self, SigningKey},
};
use ::hpke::rand_core::{TryCryptoRng, TryRng};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::convert::Infallible;

fn kat(name: &str) -> Vec<Value> {
	let all: Value =
		serde_json::from_str(include_str!("../../tests/vectors/kat.json"))
			.unwrap();
	all[name]["tests"].as_array().unwrap().clone()
}

fn ml_dsa_key(public_key: &[u8]) -> CoseKey {
	let cose_key = [
		&[0xa3, 0x01, 0x07, 0x03, 0x38, 0x31, 0x20, 0x59, 0x0a, 0x20],
		public_key,
	]
	.concat();
	let record = [&[0xa2, 0x00, 0x01, 0x01], cose_key.as_slice()].concat();
	let id = [
		&[0xa3, 0x00, 0x02, 0x01, 0x38, 0x31, 0x02, 0x58, 0x20][..],
		&Sha256::digest(&cose_key),
	]
	.concat();
	CoseKey::parse(&record, &KeyId::from_cbor(&id).unwrap()).unwrap()
}

#[test]
fn ml_dsa_87_keygen_from_seed_matches_acvp_public_keys() {
	for test in kat("ml_dsa_87_keygen") {
		let key = SigningKey::from_xi(&hex(&test["seed"]).try_into().unwrap())
			.unwrap();
		assert_eq!(
			key.public_key().public_key(),
			hex(&test["pk"]),
			"tcId {}",
			test["tcId"]
		);
	}
}

#[test]
fn ml_dsa_87_verify_accepts_exactly_the_valid_wycheproof_signatures() {
	for test in kat("ml_dsa_87_verify") {
		let result = ml_dsa::verify(
			&ml_dsa_key(&hex(&test["pk"])),
			&hex(&test["msg"]),
			&hex(&test["sig"]),
		);
		let expected = if test["valid"].as_bool().unwrap() {
			Ok(())
		} else {
			Err(Error::Signature)
		};
		assert_eq!(
			result, expected,
			"tcId {} {}",
			test["tcId"], test["comment"]
		);
	}
}

/// From <https://github.com/hpkewg/hpke-pq/blob/11b5b9541e9976fc9ce25902011d20dacc089066/test-vectors.json>.
#[test]
fn hpke_matches_the_draft_ietf_hpke_pq_vector() {
	for test in kat("hpke_mlkem1024_p384") {
		let key = DecapsulationKey::from_bytes(&hex(&test["skRm"])).unwrap();
		let public_key = hex(&test["pkRm"]);
		assert_eq!(key.public_key().public_key(), public_key);
		let mut rng = FixedRng(hex(&test["ikmE"]).into_iter());
		let (enc, ciphertext) = hpke::seal_with_rng(
			&public_key,
			&hex(&test["info"]),
			&hex(&test["aad"]),
			&hex(&test["pt"]),
			&mut rng,
		)
		.unwrap();
		assert_eq!(rng.0.len(), 0);
		assert_eq!(enc[..], hex(&test["enc"]));
		assert_eq!(ciphertext, hex(&test["ct"]));
		assert_eq!(
			key.decapsulate(&enc).unwrap().as_slice(),
			hex(&test["shared_secret"])
		);
		assert_eq!(
			key.open(
				&enc,
				&hex(&test["info"]),
				&hex(&test["aad"]),
				&ciphertext
			)
			.unwrap()
			.as_slice(),
			hex(&test["pt"])
		);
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
