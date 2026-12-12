//! Wire-format conformance through the public API.
mod common;
use common::{SEED_HEX, quorum};
use qos_key_set::{
	CoseKey, EphemeralKeyId, EphemeralKeys, Error, KeyId, QuorumKeyId,
	Signature, SignedTarget, TypedKeyId, VerifyingKey, attested_ephemeral,
	base64url,
	context::{KEY_FORWARD, KEY_FORWARD_AUTH, SHARE_POST},
	legacy::P256KeyId,
	quorum_key,
	role::Ephemeral,
	seed::{EphemeralSeed, QuorumSeed},
};
use serde_json::Value;
use std::sync::LazyLock;

static VECTORS: LazyLock<Value> = LazyLock::new(|| {
	serde_json::from_str(include_str!("../vectors.json")).unwrap()
});

fn text(value: &Value) -> &str {
	value.as_str().unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
	qos_hex::decode(text(value)).unwrap()
}

fn auth_key() -> VerifyingKey<Ephemeral> {
	let v = &VECTORS["signing_keys"]["ephemeral"];
	let id = EphemeralKeyId::from_cbor(&hex(&v["key_id"])).unwrap();
	attested_ephemeral(&id, &hex(&v["public_key_record"])).unwrap()
}

#[test]
fn public_keys_and_ids_match_the_spec() {
	assert_eq!(VECTORS["derivation"]["seed"], SEED_HEX);
	let keys = &VECTORS["signing_keys"];
	let quorum = quorum();
	let record = quorum.quorum_key().to_cbor();
	assert_eq!(record, hex(&keys["quorum"]["public_key_record"]));
	let seed = format!("eph-seed-v1:{SEED_HEX}");
	let seed = EphemeralSeed::from_file_contents(&seed).unwrap();
	let ephemeral = EphemeralKeys::from_seed(seed).unwrap();
	assert_eq!(ephemeral.auth_key().to_cbor(), auth_key().to_cbor());

	for entry in [&keys["quorum"], &keys["ephemeral"]] {
		let id = KeyId::from_text(text(&entry["key_id_text"])).unwrap();
		let key =
			CoseKey::parse(&hex(&entry["public_key_record"]), &id).unwrap();
		assert_eq!(key.public_key(), hex(&entry["public_key"]));
		assert_eq!(id.to_cbor(), hex(&entry["key_id"]));
		assert_eq!(id.to_text(), entry["key_id_text"]);
	}

	let v = &VECTORS["p256_key_id"];
	let id = P256KeyId::from_public_key(
		&qos_p256::P256Public::from_bytes(&hex(&v["public_key"])).unwrap(),
	);
	assert_eq!(id.to_cbor(), hex(&v["key_id"]));
	assert_eq!(id.to_string(), text(&v["key_id_text"]));
	assert_eq!(KeyId::from_cbor(&hex(&v["key_id"])), Ok(*id.key_id()));
}

#[test]
fn signature_records_match_the_spec() {
	let v = &VECTORS["signature"];
	assert_eq!(text(&v["context"]), KEY_FORWARD_AUTH.label());
	let msg = text(&v["message"]).as_bytes();
	let record = hex(&v["signature_record"]);
	let sig = Signature::from_cbor(&record).unwrap();
	assert_eq!(sig.to_cbor(), record);
	quorum().quorum_key().verify(KEY_FORWARD_AUTH, msg, &sig).unwrap();

	for reject in VECTORS["signature_parse_rejects"].as_array().unwrap() {
		assert!(
			Signature::from_cbor(&hex(&reject["signature_record"])).is_err(),
			"{}",
			reject["reason"]
		);
	}
}

#[test]
fn a_target_signature_does_not_verify_as_a_key_forward_auth_signature() {
	let case = &VECTORS["signature_wrong_context"];
	assert_eq!(case["context"], KEY_FORWARD_AUTH.label());
	let sig = Signature::from_cbor(&hex(&case["signature_record"])).unwrap();

	// Use the same key and message so only the signing context changes.
	let auth = auth_key();
	let id = QuorumKeyId::try_from(*auth.id().key_id()).unwrap();
	let key = quorum_key(&id, &auth.to_cbor()).unwrap();
	assert_eq!(
		key.verify(KEY_FORWARD_AUTH, &hex(&case["message"]), &sig),
		Err(Error::Signature)
	);
}

#[test]
fn malformed_public_key_records_are_refused() {
	for reject in VECTORS["public_key_parse_rejects"].as_array().unwrap() {
		let pinned = KeyId::from_cbor(&hex(&reject["pinned_key_id"])).unwrap();
		assert_eq!(
			CoseKey::parse(&hex(&reject["record"]), &pinned),
			Err(Error::PublicKey),
			"{}",
			reject["reason"]
		);
	}
}

#[test]
fn the_spec_signed_target_verifies_only_for_its_context_and_binding() {
	let v = &VECTORS;
	let t = &v["signed_target"];
	let bytes = hex(&t["signed_target"]);
	assert_eq!(bytes.len(), 6449);
	let signed = SignedTarget::from_cbor(&bytes).unwrap();
	assert_eq!(signed.to_cbor(), bytes);
	let binding: [u8; 32] = hex(&t["binding"]).try_into().unwrap();
	let wrong: [u8; 32] = hex(&t["wrong_binding"]).try_into().unwrap();
	let auth = auth_key();
	let verify = |ctx, binding| signed.verify(&auth, ctx, binding);
	let key = verify(SHARE_POST, &binding).unwrap();
	assert_eq!(
		key.to_cbor(),
		hex(&v["one_time_target_key"]["public_key_record"])
	);
	assert_eq!(key.id().to_cbor(), hex(&v["one_time_target_key"]["key_id"]));
	assert_eq!(text(&t["rejected_context"]), KEY_FORWARD.label());
	assert_eq!(verify(KEY_FORWARD, &binding).unwrap_err(), Error::Target);
	assert_eq!(verify(SHARE_POST, &wrong).unwrap_err(), Error::Target);
}

#[test]
fn seed_text_matches_the_spec() {
	for bad in [
		format!("eph-seed-v2:{SEED_HEX}"),
		format!("EPH-SEED-V1:{SEED_HEX}"),
		format!("eph-seed-v1:{SEED_HEX} "),
		format!("eph-seed-v1:{SEED_HEX}00"),
		format!(" eph-seed-v1:{SEED_HEX}"),
	] {
		let err = EphemeralSeed::from_file_contents(&bad).unwrap_err();
		assert_eq!(err, Error::SeedFile, "{bad:?}");
	}
	for case in VECTORS["seed_files"].as_array().unwrap() {
		let input = text(&case["input"]);
		let loaded = match text(&case["kind"]) {
			"ephemeral" => EphemeralSeed::from_file_contents(input).map(|_| ()),
			"quorum" => QuorumSeed::from_file_contents(input).map(|_| ()),
			kind => panic!("unexpected seed kind {kind}"),
		};
		assert_eq!(
			loaded.is_ok(),
			case["accept"].as_bool().unwrap(),
			"{input:?}"
		);
	}
}

#[test]
fn strict_decoding_accepts_only_the_deterministic_key_id_record() {
	for case in VECTORS["strict_decoding"].as_array().unwrap() {
		let input = hex(&case["input"]);
		let parsed = KeyId::from_cbor(&input);
		assert_eq!(
			parsed.is_ok(),
			case["accept"].as_bool().unwrap(),
			"{}",
			case["reason"]
		);
		if let Ok(id) = parsed {
			assert_eq!(id.to_cbor(), input);
		}
	}
}

#[test]
fn base64url_accepts_only_canonical_text() {
	for case in VECTORS["base64url"].as_array().unwrap() {
		let decoded = base64url::decode(text(&case["input"])).ok();
		assert_eq!(
			decoded,
			case["bytes"].as_str().map(|b| qos_hex::decode(b).unwrap())
		);
	}
}
