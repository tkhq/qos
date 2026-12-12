//! Backend checks using NIST ACVP, Wycheproof, draft HPKE and QOS vectors.

use super::{hex, vectors};
use crate::{
	CoseKey, Envelope, Error, KemKeyId, TypedKeyId,
	alg::KeySuite,
	context::{KEY_FORWARD, SHARE_POST},
	hpke::{self, DecapsulationKey},
	ml_dsa::{self, SigningKey},
};
use ::hpke::rand_core::{TryCryptoRng, TryRng};
use serde_json::Value;
use std::convert::Infallible;

fn kat(name: &str) -> Vec<Value> {
	let all: Value =
		serde_json::from_str(include_str!("../../tests/vectors/kat.json"))
			.unwrap();
	all[name]["tests"].as_array().unwrap().clone()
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
			&CoseKey::new(KeySuite::MlDsa87, hex(&test["pk"])),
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
		let pt = hex(&test["pt"]);
		let (enc, ct) =
			hpke::seal_with_rng(&public_key, &info, &aad, &pt, &mut rng)
				.unwrap();
		assert_eq!(rng.0.len(), 0);
		assert_eq!(enc[..], hex(&test["enc"]));
		assert_eq!(ct, hex(&test["ct"]));
		let secret = key.decapsulate(&enc).unwrap();
		assert_eq!(secret.as_slice(), hex(&test["shared_secret"]));
		let opened = key.open(&enc, &info, &aad, &ct).unwrap();
		assert_eq!(opened.as_slice(), pt);

		let rejected = Err(Error::Decryption);
		assert_eq!(key.open(&enc, &info[1..], &aad, &ct), rejected);
		assert_eq!(key.open(&enc, &info, &aad[1..], &ct), rejected);
		assert_eq!(key.open(&enc[1..], &info, &aad, &ct), rejected);
		assert_eq!(key.open(&enc, &info, &aad, &ct[1..]), rejected);
		let other = DecapsulationKey::generate().unwrap();
		assert_eq!(other.open(&enc, &info, &aad, &ct), rejected);
	}
}

// Opening a fixed QOS envelope requires importing its one-time private key.
#[test]
fn qos_envelope_matches_the_spec() {
	let v = vectors();
	let target = &v["one_time_target_key"];
	let key = DecapsulationKey::from_bytes(&hex(&target["seed"])).unwrap();
	let kid = KemKeyId::from_cbor(&hex(&target["key_id"])).unwrap();
	assert_eq!(key.public_key().to_cbor(), hex(&target["public_key_record"]));
	assert_eq!(key.public_key().key_id(), *kid.key_id());
	assert_eq!(kid.to_string(), target["key_id_text"]);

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
	assert_eq!(aad, hex(&v["envelope_inputs"]["aad"]));
	let plaintext = e["plaintext"].as_str().unwrap().as_bytes();
	let info = hex(&v["envelope_inputs"]["info"]);
	let mut rng = FixedRng(hex(&e["encapsulation_randomness"]).into_iter());
	let public = hex(&target["public_key"]);
	let (enc, ct) =
		hpke::seal_with_rng(&public, &info, &aad, plaintext, &mut rng).unwrap();
	let secret = key.decapsulate(&enc).unwrap();
	assert_eq!(secret.as_slice(), hex(&e["shared_secret"]));
	assert_eq!(rng.0.len(), 0);
	assert!(bytes.ends_with(&ct));
	let opened = envelope.open(&key, &kid, SHARE_POST, &aad).unwrap();
	assert_eq!(opened.as_slice(), plaintext);
	assert_eq!(
		envelope.open(&key, &kid, KEY_FORWARD, &aad),
		Err(Error::Decryption)
	);
}

// Invalid inputs to the backend cannot be supplied through a verified target.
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
