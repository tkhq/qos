//! Backend checks using NIST ACVP, Wycheproof, draft HPKE and QOS vectors.

use crate::{
	CoseKey, Envelope, Error, OneTimeDecryptionKey, OneTimeTargetKeyId,
	TypedKeyId,
	alg::CoseKeySuite,
	domain::{KEY_FORWARD, SHARE_POST},
	hpke::{self, DecapsulationKey},
	ml_dsa::{self, SigningKey},
};
use ::hpke::rand_core::{TryCryptoRng, TryRng};
use serde_json::Value;
use std::{convert::Infallible, sync::LazyLock};

fn hex(value: &Value) -> Vec<u8> {
	qos_encoding::hex::decode(value.as_str().unwrap()).unwrap()
}

fn kat(name: &str) -> &'static [Value] {
	static ALL: LazyLock<Value> = LazyLock::new(|| {
		serde_json::from_str(include_str!("../tests/vectors/kat.json")).unwrap()
	});
	ALL[name]["tests"].as_array().unwrap()
}

#[test]
fn ml_dsa_87_keygen_from_seed_matches_acvp_public_keys() {
	for test in kat("ml_dsa_87_keygen") {
		let key =
			SigningKey::from_seed(&hex(&test["seed"]).try_into().unwrap());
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
			&CoseKey::new(CoseKeySuite::MlDsa87, hex(&test["pk"])),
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
		let info = hex(&test["info"]);
		let aad = hex(&test["aad"]);
		let plaintext = hex(&test["pt"]);

		let (encapsulated_key, ciphertext) =
			hpke::seal_with_rng(&public_key, &info, &aad, &plaintext, &mut rng)
				.unwrap();
		assert_eq!(encapsulated_key[..], hex(&test["enc"]));
		assert_eq!(ciphertext, hex(&test["ct"]));

		let opened =
			key.open(&encapsulated_key, &info, &aad, &ciphertext).unwrap();
		assert_eq!(opened.as_slice(), plaintext);

		let enc = encapsulated_key.as_slice();
		for (field, enc, info, aad, ciphertext) in [
			("enc", &enc[1..], &info[..], &aad[..], &ciphertext[..]),
			("info", enc, &info[1..], &aad, &ciphertext),
			("aad", enc, &info, &aad[1..], &ciphertext),
			("ciphertext", enc, &info, &aad, &ciphertext[1..]),
		] {
			assert_eq!(
				key.open(enc, info, aad, ciphertext),
				Err(Error::Decryption),
				"truncated {field}"
			);
		}

		let other = DecapsulationKey::generate().unwrap();
		assert_eq!(
			other.open(&encapsulated_key, &info, &aad, &ciphertext),
			Err(Error::Decryption)
		);
	}
}

#[test]
fn qos_envelope_matches_the_spec() {
	let v: Value =
		serde_json::from_str(include_str!("../vectors.json")).unwrap();
	let target = &v["one_time_target_key"];
	let seed = hex(&target["seed"]);
	let kid = OneTimeTargetKeyId::from_cbor(&hex(&target["key_id"])).unwrap();
	let public_key = DecapsulationKey::from_bytes(&seed).unwrap().public_key();
	assert_eq!(public_key.to_cbor(), hex(&target["public_key_record"]));

	let e = &v["envelope"];
	assert_eq!(e["context"], SHARE_POST.label());
	let bytes = hex(&e["envelope"]);
	let envelope = Envelope::from_cbor(&bytes).unwrap();
	assert_eq!(envelope.to_cbor(), bytes);

	let aad = [
		hex(&v["signed_target"]["binding"]),
		hex(&v["signing_keys"]["ephemeral"]["key_id"]),
	]
	.concat();
	let plaintext = e["plaintext"].as_str().unwrap().as_bytes();

	let decrypt = |domain| {
		let key = DecapsulationKey::from_bytes(&seed).unwrap();
		OneTimeDecryptionKey::new(key, kid, domain, aad.clone())
			.decrypt(&envelope)
	};
	assert_eq!(decrypt(SHARE_POST).unwrap().as_slice(), plaintext);
	assert_eq!(decrypt(KEY_FORWARD), Err(Error::Decryption));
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
