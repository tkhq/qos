//! Every vector in vectors.json.

use crate::{
	CoseKey, Envelope, EphemeralKeyIds, EphemeralKeys, Error, KeyId, KeyTable,
	QuorumKeyId, QuorumKeys, Signature, SignedTarget, TypedKeyId, base64url,
	context::{KEY_FORWARD, KEY_FORWARD_AUTH, SHARE_POST},
	derive::{Label, derive},
	hpke::DecapsulationKey,
	legacy::{self, P256KeyId},
	ml_dsa::{self, SigningKey},
	seed::{EphemeralSeed, QuorumSeed},
};
use qos_nsm::nitro::{
	LiveV2, ManifestCommitmentKind, SetupV2, expected_manifest_commitment_pcr,
	manifest_pcr_commitment,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};

fn vectors() -> Value {
	serde_json::from_str(include_str!("../../vectors.json")).unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
	qos_hex::decode(value.as_str().unwrap()).unwrap()
}

fn text(value: &Value) -> &str {
	value.as_str().unwrap()
}

fn seed() -> [u8; 32] {
	hex(&vectors()["derivation"]["seed"]).try_into().unwrap()
}

fn quorum() -> QuorumKeys {
	QuorumKeys::from_seed(
		QuorumSeed::from_file_contents(&qos_hex::encode(&seed())).unwrap(),
	)
	.unwrap()
}

fn ephemeral() -> EphemeralKeys {
	let contents = format!("eph-seed-v1:{}", qos_hex::encode(&seed()));
	EphemeralKeys::from_seed(
		EphemeralSeed::from_file_contents(&contents).unwrap(),
	)
	.unwrap()
}

fn signing_key(label: Label) -> SigningKey {
	SigningKey::from_xi(&derive(&seed(), label)).unwrap()
}

fn bstr(bytes: &[u8]) -> Vec<u8> {
	let head = match u16::try_from(bytes.len()).unwrap() {
		len @ 0..=23 => vec![0x40 | u8::try_from(len).unwrap()],
		len @ 24..=255 => vec![0x58, u8::try_from(len).unwrap()],
		len => [&[0x59][..], &len.to_be_bytes()].concat(),
	};
	[head.as_slice(), bytes].concat()
}

fn context_record(label: &str) -> Vec<u8> {
	let len = u8::try_from(label.len()).unwrap();
	let head = if len < 24 { vec![0x60 | len] } else { vec![0x78, len] };
	[&[0xa2, 0x00, 0x06, 0x01][..], &head, label.as_bytes()].concat()
}

fn sig_structure(protected: &[u8], label: &str, msg: &[u8]) -> Vec<u8> {
	[
		&b"\x84\x6aSignature1"[..],
		&bstr(protected),
		&bstr(&context_record(label)),
		&bstr(msg),
	]
	.concat()
}

#[test]
fn signing_keys_from_the_spec_seed_reproduce_their_records_and_ids() {
	let v = vectors();
	let (quorum, ephemeral) = (quorum(), ephemeral());
	for (entry, label, record, id) in [
		(
			&v["signing_keys"]["quorum"],
			Label::QuorumMlDsa87,
			quorum.quorum_key().to_cbor(),
			*quorum.quorum_key().id().key_id(),
		),
		(
			&v["signing_keys"]["ephemeral"],
			Label::EphemeralMlDsa87,
			ephemeral.auth_key().to_cbor(),
			*ephemeral.auth_key().id().key_id(),
		),
	] {
		let public = signing_key(label).public_key();
		assert_eq!(public.public_key(), hex(&entry["public_key"]));
		assert_eq!(public.to_cbor(), hex(&entry["public_key_record"]));
		assert_eq!(record, hex(&entry["public_key_record"]));
		assert_eq!(record[4..], hex(&entry["cose_key"]));
		assert_eq!(id.digest()[..], hex(&entry["digest"]));
		assert_eq!(id.to_cbor(), hex(&entry["key_id"]));
		assert_eq!(id.to_cbor().len(), 41);
		assert_eq!(id.to_text(), text(&entry["key_id_text"]));
		assert_eq!(KeyId::from_text(text(&entry["key_id_text"])), Ok(id));
	}
}

#[test]
fn the_one_time_target_key_reproduces_its_record_and_id() {
	let v = &vectors()["one_time_target_key"];
	let key = DecapsulationKey::from_bytes(&hex(&v["fips203_seed"]))
		.unwrap()
		.public_key();
	assert_eq!(key.public_key(), hex(&v["public_key"]));
	assert_eq!(key.to_cbor(), hex(&v["public_key_record"]));
	assert_eq!(key.to_cbor()[4..], hex(&v["cose_key"]));
	assert_eq!(key.key_id().digest()[..], hex(&v["digest"]));
	assert_eq!(key.key_id().to_cbor(), hex(&v["key_id"]));
	assert_eq!(key.key_id().to_cbor().len(), 44);
	assert_eq!(key.key_id().to_text(), text(&v["key_id_text"]));
}

#[test]
fn a_p256_key_id_is_the_sha256_of_the_130_byte_key() {
	let v = &vectors()["p256_key_id"];
	let id = P256KeyId::from_public_key(
		&qos_p256::P256Public::from_bytes(&hex(&v["public_key"])).unwrap(),
	);
	assert_eq!(id.to_cbor(), hex(&v["key_id"]));
	assert_eq!(id.to_cbor().len(), 44);
	assert_eq!(id.to_string(), text(&v["key_id_text"]));
	assert_eq!(KeyId::from_cbor(&hex(&v["key_id"])), Ok(*id.key_id()));
}

#[test]
fn the_spec_signature_verifies_only_for_its_key_context_and_message() {
	let v = &vectors()["signature"];
	let quorum = quorum();
	let ctx = text(&v["context"]);
	assert_eq!(ctx, KEY_FORWARD_AUTH.label());
	let msg = text(&v["message"]).as_bytes();
	let protected = hex(&v["protected"]);
	assert_eq!(protected.len(), 60);
	assert_eq!(context_record(ctx), hex(&v["external_aad"]));
	assert_eq!(sig_structure(&protected, ctx, msg), hex(&v["sig_structure"]));
	let record = hex(&v["signature_record"]);
	assert_eq!(record.len(), 4700);
	let sig = Signature::from_cbor(&record).unwrap();
	assert_eq!(sig.to_cbor(), record);
	quorum.quorum_key().verify(KEY_FORWARD_AUTH, msg, &sig).unwrap();

	let signature = hex(&v["signature_bytes"]);
	let quorum_key = signing_key(Label::QuorumMlDsa87).public_key();
	let ephemeral_key = signing_key(Label::EphemeralMlDsa87).public_key();
	ml_dsa::verify(
		&quorum_key,
		&sig_structure(&protected, ctx, msg),
		&signature,
	)
	.unwrap();
	for reject in v["rejects"].as_array().unwrap() {
		let key = match text(&reject["key"]) {
			"quorum" => &quorum_key,
			_ => &ephemeral_key,
		};
		let input = sig_structure(
			&protected,
			text(&reject["context"]),
			text(&reject["message"]).as_bytes(),
		);
		assert_eq!(
			ml_dsa::verify(key, &input, &signature),
			Err(Error::Signature)
		);
	}
	let ephemeral = ephemeral();
	let other: QuorumKeyId =
		QuorumKeyId::from_cbor(&ephemeral.auth_key().id().to_cbor()).unwrap();
	let as_quorum =
		crate::quorum_key(&other, &ephemeral.auth_key().to_cbor()).unwrap();
	assert_eq!(
		as_quorum.verify(KEY_FORWARD_AUTH, msg, &sig),
		Err(Error::Signature)
	);
}

#[test]
fn malformed_signature_records_are_refused() {
	let v = vectors();
	for reject in v["signature_parse_rejects"].as_array().unwrap() {
		assert!(
			Signature::from_cbor(&hex(&reject["signature_record"])).is_err(),
			"{}",
			reject["reason"]
		);
	}
}

#[test]
fn a_target_signature_does_not_verify_as_a_key_forward_auth_signature() {
	let v = &vectors()["signature_wrong_context"];
	let record = Signature::from_cbor(&hex(&v["signature_record"])).unwrap();
	let target = hex(&v["message"]);
	let key = signing_key(Label::EphemeralMlDsa87).public_key();
	let record = record.to_cbor();
	let protected = &record[8..68];
	let signature = &record[record.len() - 4627..];
	ml_dsa::verify(
		&key,
		&sig_structure(protected, "qos/encryption-target/v1", &target),
		signature,
	)
	.unwrap();
	assert_eq!(
		ml_dsa::verify(
			&key,
			&sig_structure(protected, text(&v["context"]), &target),
			signature,
		),
		Err(Error::Signature)
	);
}

#[test]
fn malformed_public_key_records_are_refused() {
	for reject in vectors()["public_key_parse_rejects"].as_array().unwrap() {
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
	let v = vectors();
	let t = &v["signed_target"];
	let bytes = hex(&t["signed_target"]);
	assert_eq!(bytes.len(), 6352);
	let signed = SignedTarget::from_cbor(&bytes).unwrap();
	assert_eq!(signed.to_cbor(), bytes);
	assert_eq!(bytes[4..4 + hex(&t["target"]).len()], hex(&t["target"]));
	let binding: [u8; 32] = hex(&t["binding"]).try_into().unwrap();
	let wrong: [u8; 32] = hex(&t["wrong_binding"]).try_into().unwrap();
	let auth = ephemeral();
	let key = signed.verify(auth.auth_key(), SHARE_POST, &binding).unwrap();
	assert_eq!(
		key.to_cbor(),
		hex(&v["one_time_target_key"]["public_key_record"])
	);
	assert_eq!(key.id().to_cbor(), hex(&v["one_time_target_key"]["key_id"]));
	assert_eq!(text(&t["rejected_context"]), KEY_FORWARD.label());
	assert_eq!(
		signed.verify(auth.auth_key(), KEY_FORWARD, &binding).unwrap_err(),
		Error::Target
	);
	assert_eq!(
		signed.verify(auth.auth_key(), SHARE_POST, &wrong).unwrap_err(),
		Error::Target
	);
}

#[test]
fn the_spec_envelope_opens_with_its_info_and_aad() {
	let v = vectors();
	let e = &v["envelope"];
	let info = hex(&v["envelope_inputs"]["info"]);
	let aad = hex(&v["envelope_inputs"]["aad"]);
	assert_eq!(info.len(), 67);
	let kid = &hex(&v["one_time_target_key"]["digest"]);
	let info_for = |label: &str| {
		[
			&[
				0xa4, 0x00, 0x09, 0x01, 0x3a, 0x00, 0x01, 0x00, 0x00, 0x02,
				0x58, 0x20,
			][..],
			kid,
			&[0x03],
			&context_record(label),
		]
		.concat()
	};
	assert_eq!(info, info_for(text(&e["context"])));
	let key_forward_info = info_for(KEY_FORWARD.label());
	let expected_aad = [
		hex(&v["signed_target"]["binding"]),
		hex(&v["signing_keys"]["ephemeral"]["key_id"]),
	]
	.concat();
	assert_eq!(aad, expected_aad);
	assert_eq!(hex(&e["aad"]), aad);

	let bytes = hex(&e["envelope"]);
	assert_eq!(Envelope::from_cbor(&bytes).unwrap().to_cbor(), bytes);
	assert_eq!(bytes[12..44], kid[..]);
	let enc = &bytes[48..48 + 1568];
	let ciphertext = &bytes[48 + 1568 + 3..];
	let key = DecapsulationKey::from_bytes(&hex(
		&v["one_time_target_key"]["fips203_seed"],
	))
	.unwrap();
	assert_eq!(
		key.decapsulate(enc).unwrap().as_slice(),
		hex(&e["shared_secret"])
	);
	assert_eq!(
		key.open(enc, &info, &aad, ciphertext).unwrap().as_slice(),
		text(&e["plaintext"]).as_bytes()
	);
	let mut changed_enc = enc.to_vec();
	changed_enc[0] ^= 1;
	for (enc, info) in [
		(enc, &info[..info.len() - 1]),
		(&changed_enc[..], &info[..]),
		(enc, &key_forward_info[..]),
	] {
		assert_eq!(
			key.open(enc, info, &aad, ciphertext),
			Err(Error::Decryption)
		);
	}
}

fn check_pcr_commitment<K: ManifestCommitmentKind>(
	d: &Value,
	manifest_hash: &[u8],
	public_key: &[u8],
) {
	assert_eq!(text(&d["domain"]), K::DOMAIN);
	let commitment =
		manifest_pcr_commitment::<K>(manifest_hash, public_key).unwrap();
	assert_eq!(
		Sha384::digest(text(&d["input"]).as_bytes())[..],
		commitment[..]
	);
	assert_eq!(commitment[..], hex(&d["commitment"]));
	let pcr = expected_manifest_commitment_pcr::<K>(manifest_hash, public_key)
		.unwrap();
	assert_eq!(pcr[..], hex(&d["pcr"]));
}

#[test]
fn the_spec_pcr_commitments_reproduce_for_both_domains() {
	let v = &vectors()["pcr_commitment"];
	let key_ids = hex(&v["ephemeral_key_ids"]);
	assert_eq!(key_ids.len(), 90);
	assert_eq!(
		EphemeralKeyIds::from_cbor(&key_ids).unwrap().to_cbor(),
		key_ids
	);
	let manifest_hash = hex(&v["manifest_hash"]);
	let public_key =
		[hex(&vectors()["p256_key_id"]["public_key"]), key_ids].concat();
	check_pcr_commitment::<SetupV2>(&v["setup"], &manifest_hash, &public_key);
	check_pcr_commitment::<LiveV2>(&v["live"], &manifest_hash, &public_key);
}

#[test]
fn the_spec_key_table_loads_in_any_json_layout_and_each_malformed_table_is_refused()
 {
	let v = &vectors()["key_table"];
	let load = |case: &Value, table: &str| {
		let ids: Vec<KeyId> = case["ids"]
			.as_array()
			.unwrap()
			.iter()
			.map(|id| KeyId::from_text(text(id)).unwrap())
			.collect();
		let quorum = QuorumKeyId::try_from(
			KeyId::from_text(text(&case["quorum_key_id"])).unwrap(),
		)
		.unwrap();
		KeyTable::from_json(table.as_bytes(), &ids, &quorum)
			.map(|t| (t, quorum))
	};
	let entries: Value = serde_json::from_str(text(&v["table"])).unwrap();
	let reordered: Vec<String> = entries
		.as_array()
		.unwrap()
		.iter()
		.map(|e| {
			format!(
				r#"{{ "type": {}, "key": {}, "id": {{ "type": {}, "id": {} }} }}"#,
				e["type"], e["key"], e["id"]["type"], e["id"]["id"]
			)
		})
		.collect();
	for layout in [
		serde_json::to_string_pretty(&entries).unwrap(),
		format!("[\n  {}\n]\n", reordered.join(",\n  ")),
	] {
		load(v, &layout).unwrap();
	}
	let (table, quorum_id) = load(v, text(&v["table"])).unwrap();
	let p256 = legacy::quorum_key_p256(
		&quorum_id,
		table.key(quorum_id.key_id()).unwrap(),
	)
	.unwrap();
	assert_eq!(p256.to_bytes(), hex(&vectors()["p256_key_id"]["public_key"]));
	let quorum = quorum();
	let ml_dsa = quorum.quorum_key().id();
	assert_eq!(
		&crate::quorum_key(&ml_dsa, table.key(ml_dsa.key_id()).unwrap())
			.unwrap(),
		quorum.quorum_key()
	);
	let e = &entries[0];
	for entry in [
		json!([e["id"], e["key"], e["type"]]),
		json!({"id": [e["id"]["id"], e["id"]["type"]], "key": e["key"], "type": e["type"]}),
	] {
		let mut table = entries.clone();
		table[0] = entry;
		assert_eq!(load(v, &table.to_string()).unwrap_err(), Error::KeyTable);
	}
	for reject in v["rejects"].as_array().unwrap() {
		assert!(
			load(reject, text(&reject["table"])).is_err(),
			"{}",
			reject["reason"]
		);
	}
}

#[test]
fn seed_files_load_only_as_their_own_kind() {
	for case in vectors()["seed_files"].as_array().unwrap() {
		let input = text(&case["input"]);
		let loaded = match text(&case["kind"]) {
			"ephemeral" => EphemeralSeed::from_file_contents(input).map(|_| ()),
			_ => QuorumSeed::from_file_contents(input).map(|_| ()),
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
	for case in vectors()["strict_decoding"].as_array().unwrap() {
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
	for case in vectors()["base64url"].as_array().unwrap() {
		let decoded = base64url::decode(text(&case["input"])).ok();
		assert_eq!(
			decoded,
			case["bytes"].as_str().map(|b| qos_hex::decode(b).unwrap())
		);
	}
}
