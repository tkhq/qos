use borsh::{BorshDeserialize, BorshSerialize};
use qos_core::protocol::QosHash;
use qos_crypto::sha_256;
use serde::{Deserialize, Serialize};

use super::*;
use VerificationError::NoMatchingSigner;

#[derive(
	Clone,
	Debug,
	PartialEq,
	Eq,
	Serialize,
	Deserialize,
	BorshSerialize,
	BorshDeserialize,
)]
struct Quote {
	pair: String,
	#[serde(with = "qos_json::string_or_numeric")]
	price: u64,
	#[serde(skip)]
	#[borsh(skip)]
	note: String,
}

fn quote() -> Quote {
	Quote { pair: "AAA/BBB".into(), price: 250, note: String::new() }
}

#[test]
fn qos_json_value_returns_only_fields_in_the_signed_encoding() {
	let signer = pair(1);
	let mut value = quote();
	value.note = "unsigned".into();
	let signature = sign(&signer, &qos_json::to_vec(&value).unwrap());
	let payload =
		PayloadWithSignature::from_qos_json_value(&value, signature).unwrap();
	let result = Peer::with_key(&signer)
		.verifier()
		.with_payload(&payload)
		.verify()
		.unwrap();
	assert_eq!(result.into_payload(), quote());
}

#[test]
fn qos_json_wire_input_is_canonicalized() {
	let signer = pair(1);
	let signature = sign(&signer, br#"{"pair":"AAA/BBB","price":"250"}"#);
	let payload = PayloadWithSignature::<Quote>::from_qos_json_bytes(
		br#"{ "price":250, "pair":"AAA/BBB" }"#,
		signature,
	)
	.unwrap();
	let result = Peer::with_key(&signer)
		.verifier()
		.with_payload(&payload)
		.verify()
		.unwrap();
	assert_eq!(result.payload(), &quote());
}

#[test]
fn changed_json_value_is_refused() {
	let signer = pair(1);
	let signature = sign(&signer, &qos_json::to_vec(&quote()).unwrap());
	let different = Quote { price: 251, ..quote() };
	let payload =
		PayloadWithSignature::from_qos_json_value(&different, signature)
			.unwrap();
	let proof = Peer::with_key(&signer).verifier().with_payload(&payload);
	assert_eq!(proof.verify().unwrap_err(), NoMatchingSigner);
}

#[test]
fn qos_hash_returns_only_fields_in_the_borsh_encoding() {
	let signer = pair(1);
	let value = Quote { note: "unsigned".into(), ..quote() };
	let payload = PayloadWithSignature::from_value_with_signed_qos_hash(
		&value,
		sign(&signer, &value.qos_hash()),
	)
	.unwrap();
	let result = Peer::with_key(&signer)
		.verifier()
		.with_payload(&payload)
		.verify()
		.unwrap();
	assert_eq!(result.payload(), &quote());
}

#[test]
fn changed_borsh_value_is_refused() {
	let signer = pair(1);
	let payload = PayloadWithSignature::from_value_with_signed_qos_hash(
		&Quote { price: 251, ..quote() },
		sign(&signer, &quote().qos_hash()),
	)
	.unwrap();
	let proof = Peer::with_key(&signer).verifier().with_payload(&payload);
	assert_eq!(proof.verify().unwrap_err(), NoMatchingSigner);
}

#[test]
fn sha256_returns_the_whole_preimage() {
	let boot = Boot::standard();
	let input = b"receipt:doc-1";
	let payload = PayloadWithSignature::from_sha256_input(
		input,
		sign(&boot.live, &sha_256(input)),
	);
	let result = boot.endorsed().with_payload(&payload).verify(at()).unwrap();
	assert_eq!(result.into_payload().into_vec(), input);
}

#[test]
fn changing_the_sha256_domain_is_refused() {
	let signer = pair(1);
	let signature = sign(&signer, &sha_256(b"receipt\0doc-1"));
	let payload =
		PayloadWithSignature::from_sha256_input(b"invoice\0doc-1", signature);
	let proof = Peer::with_key(&signer).verifier().with_payload(&payload);
	assert_eq!(proof.verify().unwrap_err(), NoMatchingSigner);
}

#[test]
fn exact_bytes_include_trailing_whitespace() {
	let signer = pair(1);
	let payload =
		PayloadWithSignature::from_exact_bytes(b"250 ", sign(&signer, b"250"));
	let proof = Peer::with_key(&signer).verifier().with_payload(&payload);
	assert_eq!(proof.verify().unwrap_err(), NoMatchingSigner);
}

#[test]
fn a_quorum_signature_cannot_substitute_for_the_live_key() {
	let boot = Boot::standard();
	let proof = boot.endorsed().with_payload(&signed(&boot.quorum));
	assert_eq!(proof.verify(at()).unwrap_err(), NoMatchingSigner);
}

#[test]
fn a_rotated_key_is_identified_in_the_result() {
	let second = pair(2);
	let mut app = Peer::with_key(&pair(1));
	app.keys.push(key(&second));
	let proof = app.verifier().with_payload(&signed(&second));
	app.keys.clear();
	let result = proof.verify().unwrap();
	assert_eq!(result.quorum_key(), &key(&second));
	assert_eq!(result.payload().as_bytes(), MESSAGE);
}

#[test]
fn a_bare_signature_cannot_choose_between_composites_with_one_signing_point() {
	let signer = pair(1);
	let mut app = Peer::with_key(&signer);
	let mut different = pair(2).public_key().to_bytes();
	different[65..]
		.copy_from_slice(&signer.public_key().signing_public_key_bytes());
	app.keys.push(PublicKey::from_qos_p256_bytes(&different).unwrap());
	let proof = app.verifier().with_payload(&signed(&signer));
	assert_eq!(proof.verify().unwrap_err(), NoMatchingSigner);
}

#[test]
fn pins_and_signatures_round_trip_through_hex() {
	let signer = pair(1);
	let hex = qos_hex::encode(&signer.public_key().to_bytes());
	let pin = PublicKey::from_qos_p256_hex_const(&hex);
	assert_eq!(pin, PublicKey::from_qos_p256_hex(&hex).unwrap());
	let signature = Signature::from_p256_hex(&qos_hex::encode(
		&signer.sign(MESSAGE).unwrap(),
	))
	.unwrap();
	let app = Peer { keys: vec![pin] };
	app.verifier()
		.with_payload(&PayloadWithSignature::from_exact_bytes(
			MESSAGE, signature,
		))
		.verify()
		.unwrap();

	let hash = qos_hex::encode(&sha_256(MESSAGE));
	assert_eq!(
		ManifestHash::from_hex_const(&hash),
		ManifestHash::from_hex(&hash).unwrap()
	);
}

#[test]
fn a_malformed_encryption_point_invalidates_the_whole_key() {
	let mut bytes = pair(1).public_key().to_bytes();
	bytes[..65].fill(0);
	assert!(PublicKey::from_qos_p256_bytes(&bytes).is_err());
	let bad = PublicKey::from_qos_p256_hex_const(&qos_hex::encode(&bytes));
	let app = Peer { keys: vec![bad] };
	assert_eq!(
		app.verifier().with_payload(&signed(&pair(1))).verify().unwrap_err(),
		NoMatchingSigner
	);
}

#[test]
fn malformed_hex_and_lengths_are_refused() {
	assert!(ManifestHash::from_hex("00").is_err());
	assert!(PublicKey::from_qos_p256_hex("04").is_err());
	assert!(Signature::from_p256_hex(&"zz".repeat(64)).is_err());
	assert!(Signature::from_p256_bytes(&[0; 63]).is_err());
}
