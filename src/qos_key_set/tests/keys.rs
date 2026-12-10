//! Key holders, typed public keys and ids, key tables and seed files.

use qos_key_set::{
	EncryptionKey, Envelope, EphemeralKeyId, EphemeralKeys, Error, Jwk, KeyId,
	KeyTable, OneTimeKey, OperatorKeyId, OperatorKeys, QuorumKeyId, QuorumKeys,
	Signature, SignedTarget, TypedKeyId, base64url,
	context::{
		EncryptContext, KEY_FORWARD, KEY_FORWARD_AUTH, MANIFEST_APPROVAL,
		SHARE_POST, SignContext,
	},
	encrypt_to_attested_target, operator_key, quorum_key,
	role::{Operator, Quorum, Target},
	seed::{EphemeralSeed, OperatorSeed, QuorumSeed},
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const SEED_HEX: &str =
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn vectors() -> Value {
	serde_json::from_str(include_str!("../vectors.json")).unwrap()
}

fn quorum() -> QuorumKeys {
	QuorumKeys::from_seed(QuorumSeed::from_file_contents(SEED_HEX).unwrap())
		.unwrap()
}

fn ephemeral() -> EphemeralKeys {
	EphemeralKeys::from_seed(
		EphemeralSeed::from_file_contents(&format!("eph-seed-v1:{SEED_HEX}"))
			.unwrap(),
	)
	.unwrap()
}

fn verified_target(
	ctx: EncryptContext<Target>,
) -> (OneTimeKey, EncryptionKey<Target>) {
	let binding = Sha256::digest(b"manifest").into();
	let (one_time, target) = ephemeral().new_target(ctx, &binding).unwrap();
	let key = target.verify(ephemeral().auth_key(), ctx, &binding).unwrap();
	(one_time, key)
}

fn operator(byte: u8) -> OperatorKeys {
	let hex = qos_hex::encode(&[byte; 32]);
	OperatorKeys::from_seed(
		OperatorSeed::from_file_contents(&format!("op-seed-v1:{hex}")).unwrap(),
	)
	.unwrap()
}

#[test]
fn holders_from_fixed_seeds_reproduce_the_vector_keys_and_ids() {
	let v = vectors();
	let quorum = quorum();
	let ephemeral = ephemeral();
	for (entry, jwk, id) in [
		(
			&v["signing_keys"]["quorum"],
			quorum.quorum_key().to_jwk(),
			quorum.quorum_key().id().to_string(),
		),
		(
			&v["signing_keys"]["ephemeral"],
			ephemeral.auth_key().to_jwk(),
			ephemeral.auth_key().id().to_string(),
		),
	] {
		assert_eq!(jwk, entry["jwk"].as_str().unwrap());
		assert_eq!(id, entry["key_id"].as_str().unwrap());
	}
	let jws: Signature =
		v["signature"]["jws"].as_str().unwrap().parse().unwrap();
	assert_eq!(jws.to_string(), v["signature"]["jws"].as_str().unwrap());
	let msg = v["signature"]["message"].as_str().unwrap().as_bytes();
	quorum.quorum_key().verify(KEY_FORWARD_AUTH, msg, &jws).unwrap();
	let app = SignContext::<Quorum>::app("test.app/v1").unwrap();
	assert_eq!(
		quorum.quorum_key().verify(app, msg, &jws),
		Err(Error::Signature)
	);
	let envelope = v["envelope"]["envelope"].as_str().unwrap();
	assert_eq!(
		Envelope::from_json(envelope.as_bytes()).unwrap().to_json(),
		envelope
	);
}

#[test]
fn signatures_verify_only_for_their_key_context_and_message() {
	let quorum = quorum();
	let sig = quorum.sign(KEY_FORWARD_AUTH, b"message").unwrap();
	let text = sig.to_string();
	let signer = operator(1);
	let approval = signer.sign(MANIFEST_APPROVAL, b"manifest").unwrap();
	signer
		.auth_key()
		.verify(MANIFEST_APPROVAL, b"manifest", &approval)
		.unwrap();
	assert_eq!(
		operator(2).auth_key().verify(
			MANIFEST_APPROVAL,
			b"manifest",
			&approval
		),
		Err(Error::Signature)
	);
	let (header, sig) = text.split_once("..").unwrap();
	for bad in [
		format!("{header}.e30.{sig}"),
		format!("{header}..{sig}="),
		format!("{header}..{}", &sig[4..]),
	] {
		assert_eq!(bad.parse::<Signature>(), Err(Error::Signature), "{bad}");
	}
}

#[test]
fn a_target_opens_one_envelope_for_its_context_binding_and_aad() {
	let binding = Sha256::digest(b"manifest").into();
	for (signer, (one_time, target)) in [
		(None, ephemeral().new_target(SHARE_POST, &binding).unwrap()),
		(
			Some(operator(1)),
			operator(1).new_target(SHARE_POST, &binding).unwrap(),
		),
	] {
		let key = match &signer {
			None => target.verify(ephemeral().auth_key(), SHARE_POST, &binding),
			Some(op) => target.verify(op.auth_key(), SHARE_POST, &binding),
		}
		.unwrap();
		assert_eq!(
			target
				.verify(operator(2).auth_key(), SHARE_POST, &binding)
				.unwrap_err(),
			Error::Signature
		);
		let envelope = key.encrypt(b"aad", b"share").unwrap();
		let parsed =
			Envelope::from_json(envelope.to_json().as_bytes()).unwrap();
		assert_eq!(parsed, envelope);
		assert_eq!(
			one_time.decrypt(b"aad", &parsed).unwrap().as_slice(),
			b"share"
		);
	}
}

#[test]
fn envelope_parsing_rejects_other_members_alg_kid_length_and_enc_length() {
	let json = vectors()["envelope"]["envelope"].as_str().unwrap().to_owned();
	let value: Value = serde_json::from_str(&json).unwrap();
	let member = |name: &str| value[name].as_str().unwrap();
	for bad in [
		json.replace("\"alg\"", "\"x\":\"\",\"alg\""),
		json.replace("QOS-HPKE-ML-KEM-1024", "QOS-HPKE-ML-KEM-768"),
		json.replace(member("kid"), &base64url::encode(&[0; 31])),
		json.replace(member("enc"), &base64url::encode(&[0; 1567])),
	] {
		assert_eq!(Envelope::from_json(bad.as_bytes()), Err(Error::Envelope));
	}
}

#[test]
fn pinned_keys_load_only_against_their_own_id_and_suite() {
	let quorum = quorum();
	let jwk = quorum.quorum_key().to_jwk();
	let id = quorum.quorum_key().id();
	assert_eq!(&quorum_key(&id, jwk.as_bytes()).unwrap(), quorum.quorum_key());
	let other: QuorumKeyId =
		operator(1).auth_key().id().to_string().parse().unwrap();
	assert_eq!(quorum_key(&other, jwk.as_bytes()), Err(Error::KeyId));
	let as_operator: OperatorKeyId = id.to_string().parse().unwrap();
	assert_eq!(
		&operator_key(&as_operator, jwk.as_bytes()).unwrap().to_jwk(),
		&jwk
	);
	let digest = id.to_string().split_once(':').unwrap().1.to_owned();
	for text in [format!("ml-kem-1024:{digest}"), format!("p256:{digest}")] {
		assert_eq!(text.parse::<QuorumKeyId>(), Err(Error::KeyId), "{text}");
		assert_eq!(text.parse::<EphemeralKeyId>(), Err(Error::KeyId), "{text}");
		assert!(text.parse::<KeyId>().is_ok());
	}
}

#[test]
fn key_table_loads_only_the_canonical_form_of_exactly_the_referenced_keys() {
	let mut keys: Vec<(KeyId, String)> = [1, 2]
		.map(|b| {
			let auth = operator(b);
			(*auth.auth_key().id().key_id(), auth.auth_key().to_jwk())
		})
		.into_iter()
		.collect();
	keys.sort_by_key(|(id, _)| id.to_string());
	let ids = [keys[0].0, keys[1].0];
	let table = format!("[{},{}]", keys[0].1, keys[1].1);
	let loaded =
		KeyTable::from_json(table.as_bytes(), &[ids[1], ids[0], ids[1]])
			.unwrap();
	let op_id: OperatorKeyId = ids[0].to_string().parse().unwrap();
	assert_eq!(
		loaded.verifying_key::<Operator>(&op_id).unwrap().to_jwk(),
		keys[0].1
	);
	let missing: OperatorKeyId =
		quorum().quorum_key().id().to_string().parse().unwrap();
	assert_eq!(
		loaded.verifying_key::<Operator>(&missing).unwrap_err(),
		Error::KeyTable
	);

	let kem_named: KeyId =
		ids[0].to_string().replace("ml-dsa-87", "ml-kem-1024").parse().unwrap();
	for (bad, referenced) in [
		(format!("[{},{}]", keys[1].1, keys[0].1), ids.to_vec()),
		(format!("[{},{}]", keys[0].1, keys[0].1), ids.to_vec()),
		(format!("[{}, {}]", keys[0].1, keys[1].1), ids.to_vec()),
		(format!("[{},{}]\n", keys[0].1, keys[1].1), ids.to_vec()),
		(table.clone(), vec![ids[0]]),
		(format!("[{}]", keys[0].1), ids.to_vec()),
		(table.clone(), vec![kem_named, ids[1]]),
		(format!("{{\"keys\":{table}}}"), ids.to_vec()),
		(
			format!(
				"[{},{}]",
				keys[0].1.replacen('{', "{\"kid\":\"x\",", 1),
				keys[1].1
			),
			ids.to_vec(),
		),
	] {
		assert_eq!(
			KeyTable::from_json(bad.as_bytes(), &referenced).unwrap_err(),
			Error::KeyTable,
			"{bad:.40}"
		);
	}
}

#[test]
fn seed_files_load_only_as_their_own_kind() {
	let dir = std::env::temp_dir()
		.join(format!("qos_key_set_seed_files_{}", std::process::id()));
	std::fs::create_dir_all(&dir).unwrap();
	let write = |name: &str, contents: &str| {
		let path = dir.join(name);
		std::fs::write(&path, contents).unwrap();
		path
	};
	let bare = write("quorum.key", &format!("{SEED_HEX}\n"));
	let eph = write("ephemeral.key", &format!("eph-seed-v1:{SEED_HEX}"));
	let op = write("operator.seed", &format!("op-seed-v1:{SEED_HEX}\n"));
	let expected: [u8; 32] =
		qos_hex::decode(SEED_HEX).unwrap().try_into().unwrap();

	assert_eq!(QuorumSeed::from_file(&bare).unwrap().as_bytes(), &expected);
	assert_eq!(EphemeralSeed::from_file(&eph).unwrap().as_bytes(), &expected);
	assert_eq!(OperatorSeed::from_file(&op).unwrap().as_bytes(), &expected);
	for path in [&bare, &op] {
		assert_eq!(
			EphemeralSeed::from_file(path).unwrap_err(),
			Error::SeedFile
		);
	}
	for path in [&bare, &eph] {
		assert_eq!(OperatorSeed::from_file(path).unwrap_err(), Error::SeedFile);
	}
	for path in [&eph, &op] {
		assert_eq!(QuorumSeed::from_file(path).unwrap_err(), Error::SeedFile);
	}
	for bad in [
		format!("eph-seed-v2:{SEED_HEX}"),
		format!("EPH-SEED-V1:{SEED_HEX}"),
		format!("eph-seed-v1:{SEED_HEX} "),
		format!("eph-seed-v1:{SEED_HEX}00"),
		format!(" eph-seed-v1:{SEED_HEX}"),
	] {
		let path = write("bad.key", &bad);
		assert_eq!(
			EphemeralSeed::from_file(&path).unwrap_err(),
			Error::SeedFile,
			"{bad:?}"
		);
	}
	std::fs::write(dir.join("binary.key"), [0xff; 76]).unwrap();
	assert_eq!(
		EphemeralSeed::from_file(dir.join("binary.key")).unwrap_err(),
		Error::SeedFile
	);
	assert!(matches!(
		QuorumSeed::from_file(dir.join("absent.key")),
		Err(Error::SeedFileRead(std::io::ErrorKind::NotFound))
	));
	std::fs::remove_dir_all(&dir).unwrap();
}

fn replace_char(text: &str, i: usize) -> String {
	let mut bytes = text.as_bytes().to_vec();
	bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
	String::from_utf8(bytes).unwrap()
}

#[test]
fn a_jws_with_any_changed_character_or_a_non_canonical_header_is_rejected() {
	let quorum = quorum();
	let text = quorum.sign(KEY_FORWARD_AUTH, b"message").unwrap().to_string();
	let verifies = |jws: &str| {
		jws.parse::<Signature>().is_ok_and(|sig| {
			quorum
				.quorum_key()
				.verify(KEY_FORWARD_AUTH, b"message", &sig)
				.is_ok()
		})
	};
	assert!(verifies(&text));
	for i in 0..text.len() {
		assert!(!verifies(&replace_char(&text, i)), "character {i}");
	}

	let (header, sig) = text.split_once("..").unwrap();
	let json = String::from_utf8(base64url::decode(header).unwrap()).unwrap();
	let ctx = r#""ctx":"qos/key-forward-auth/v1","#;
	for bad in [
		json.replacen('{', r#"{"b64":false,"#, 1),
		json.replacen(ctx, "", 1).replacen('{', &format!("{{{ctx}"), 1),
		json.replacen(',', ", ", 1),
		json.replacen("ML-DSA-87", "ML-DSA-65", 1),
		json.replacen(r#""crit":["ctx"],"#, "", 1),
	] {
		assert_ne!(bad, json);
		assert!(
			!verifies(&format!("{}..{sig}", base64url::encode(bad.as_bytes()))),
			"{bad}"
		);
	}
}

#[test]
fn an_envelope_does_not_open_for_another_aad_context_kid_or_character() {
	let (one_time, key) = verified_target(SHARE_POST);
	let envelope = key.encrypt(b"aad", b"share").unwrap();
	assert_eq!(one_time.decrypt(b"aae", &envelope), Err(Error::Decryption));

	let (_, key) = verified_target(SHARE_POST);
	let json = key.encrypt(b"aad", b"share").unwrap().to_json();
	let value: Value = serde_json::from_str(&json).unwrap();
	let start =
		|member: &str| json.find(value[member].as_str().unwrap()).unwrap();
	let positions = (start("ciphertext")..json.len() - 2)
		.step_by(53)
		.chain(start("kid")..start("kid") + 43);
	for i in positions {
		let (one_time, key) = verified_target(SHARE_POST);
		let json = key.encrypt(b"aad", b"share").unwrap().to_json();
		let tampered = replace_char(&json, i);
		if let Ok(envelope) = Envelope::from_json(tampered.as_bytes()) {
			assert_eq!(
				one_time.decrypt(b"aad", &envelope),
				Err(Error::Decryption),
				"character {i}"
			);
		}
	}
}

#[test]
fn a_signed_target_round_trips_as_json_and_parses_strictly() {
	let binding = Sha256::digest(b"manifest").into();
	let (_, target) = ephemeral().new_target(KEY_FORWARD, &binding).unwrap();
	let json = target.to_json();
	let parsed = SignedTarget::from_json(json.as_bytes()).unwrap();
	assert_eq!(parsed, target);
	parsed.verify(ephemeral().auth_key(), KEY_FORWARD, &binding).unwrap();

	let value: Value = serde_json::from_str(&json).unwrap();
	let hash = value["target"]["manifest_hash"].as_str().unwrap();
	let kem_key = value["target"]["key"].to_string();
	for (bad, error) in [
		(json.replacen('{', r#"{"x":"","#, 1), Error::Target),
		(json.replacen(hash, &base64url::encode(&[0; 31]), 1), Error::Target),
		(
			json.replacen(&kem_key, &quorum().quorum_key().to_jwk(), 1),
			Error::Target,
		),
		(
			json.replacen(r#""kty":"AKP""#, r#""kty":"OKP""#, 1),
			Error::PublicKey,
		),
		(json.replacen("..", ".e30.", 1), Error::Signature),
	] {
		assert_ne!(bad, json);
		assert_eq!(
			SignedTarget::from_json(bad.as_bytes()),
			Err(error),
			"{bad:.80}"
		);
	}
}

#[test]
fn the_spec_signed_target_verifies_only_for_its_context() {
	let v = &vectors()["signed_target"];
	let target: Value =
		serde_json::from_str(v["target"].as_str().unwrap()).unwrap();
	let json = qos_json::to_string(&serde_json::json!({
		"signature": v["jws"],
		"target": target,
	}))
	.unwrap();
	let signed = SignedTarget::from_json(json.as_bytes()).unwrap();
	assert_eq!(signed.to_json(), json);
	let binding: [u8; 32] = qos_hex::decode(v["binding"].as_str().unwrap())
		.unwrap()
		.try_into()
		.unwrap();
	let auth = ephemeral();
	let key = signed.verify(auth.auth_key(), SHARE_POST, &binding).unwrap();
	assert_eq!(
		key.id().to_string(),
		vectors()["one_time_target_key"]["key_id"]
	);
	assert_eq!(v["rejected_context"], KEY_FORWARD.label());
	assert_eq!(
		signed.verify(auth.auth_key(), KEY_FORWARD, &binding).unwrap_err(),
		Error::Target
	);
}

#[derive(Clone, Copy)]
struct SenderInputs<'a> {
	public_key: &'a [u8],
	user_data: &'a [u8],
	auth_key: &'a [u8],
	target: &'a SignedTarget,
	ctx: EncryptContext<Target>,
	manifest_hash: &'a [u8; 32],
}

impl SenderInputs<'_> {
	fn encrypt(self) -> Result<Envelope, Error> {
		encrypt_to_attested_target(
			self.public_key,
			self.user_data,
			self.auth_key,
			self.target,
			self.ctx,
			self.manifest_hash,
			b"share",
		)
	}
}

#[test]
fn a_sender_encrypts_only_to_a_target_its_attestation_and_manifest_approve() {
	let manifest_hash: [u8; 32] = Sha256::digest(b"manifest").into();
	let enclave = ephemeral();
	let id = enclave.auth_key().id().to_string();
	let auth = enclave.auth_key().to_jwk();
	let (one_time, target) =
		enclave.new_target(SHARE_POST, &manifest_hash).unwrap();
	let base = SenderInputs {
		public_key: id.as_bytes(),
		user_data: &manifest_hash,
		auth_key: auth.as_bytes(),
		target: &target,
		ctx: SHARE_POST,
		manifest_hash: &manifest_hash,
	};
	let envelope = base.encrypt().unwrap();
	let aad = [manifest_hash.as_slice(), id.as_bytes()].concat();
	assert_eq!(one_time.decrypt(&aad, &envelope).unwrap().as_slice(), b"share");

	let other_hash: [u8; 32] = Sha256::digest(b"other manifest").into();
	let operator_id = operator(1).auth_key().id().to_string();
	let operator_jwk = operator(1).auth_key().to_jwk();
	let (_, operator_target) =
		operator(1).new_target(SHARE_POST, &manifest_hash).unwrap();
	let kem_id = id.replace("ml-dsa-87", "ml-kem-1024");
	for (i, (inputs, error)) in [
		(SenderInputs { public_key: b"\xff", ..base }, Error::KeyId),
		(SenderInputs { public_key: kem_id.as_bytes(), ..base }, Error::KeyId),
		(
			SenderInputs { public_key: operator_id.as_bytes(), ..base },
			Error::KeyId,
		),
		(
			SenderInputs { auth_key: operator_jwk.as_bytes(), ..base },
			Error::KeyId,
		),
		(SenderInputs { user_data: &other_hash, ..base }, Error::UserData),
		(
			SenderInputs { user_data: &manifest_hash[..31], ..base },
			Error::UserData,
		),
		(SenderInputs { target: &operator_target, ..base }, Error::Signature),
		(SenderInputs { ctx: KEY_FORWARD, ..base }, Error::Target),
		(
			SenderInputs {
				user_data: &other_hash,
				manifest_hash: &other_hash,
				..base
			},
			Error::Target,
		),
	]
	.into_iter()
	.enumerate()
	{
		assert_eq!(inputs.encrypt(), Err(error), "check {i}");
	}
}

#[test]
fn a_key_forward_envelope_verifies_against_the_pinned_quorum_key_alone() {
	let (_, key) = verified_target(KEY_FORWARD);
	let envelope = key.encrypt(b"aad", b"quorum seed").unwrap().to_json();
	let sender = quorum();
	let sig =
		sender.sign(KEY_FORWARD_AUTH, envelope.as_bytes()).unwrap().to_string();
	let pinned: QuorumKeyId =
		sender.quorum_key().id().to_string().parse().unwrap();
	let jwk = sender.quorum_key().to_jwk();
	drop(sender);

	let verifier = quorum_key(&pinned, jwk.as_bytes()).unwrap();
	let sig: Signature = sig.parse().unwrap();
	verifier.verify(KEY_FORWARD_AUTH, envelope.as_bytes(), &sig).unwrap();
	let other = key.encrypt(b"aad", b"quorum seed").unwrap().to_json();
	assert_eq!(
		verifier.verify(KEY_FORWARD_AUTH, other.as_bytes(), &sig),
		Err(Error::Signature)
	);
}

#[test]
fn objects_given_as_positional_arrays_are_rejected() {
	let jwk = quorum().quorum_key().to_jwk();
	let id = *quorum().quorum_key().id().key_id();
	let j: Value = serde_json::from_str(&jwk).unwrap();
	let jwk_array = serde_json::json!([j["alg"], j["kty"], j["pub"]]);
	assert!(Jwk::parse(jwk.as_bytes(), &id).is_ok());
	assert_eq!(
		Jwk::parse(jwk_array.to_string().as_bytes(), &id),
		Err(Error::PublicKey)
	);

	let (_, key) = verified_target(SHARE_POST);
	let envelope = key.encrypt(b"aad", b"share").unwrap().to_json();
	let e: Value = serde_json::from_str(&envelope).unwrap();
	let envelope_array =
		serde_json::json!([e["alg"], e["ciphertext"], e["enc"], e["kid"]]);
	assert!(Envelope::from_json(envelope.as_bytes()).is_ok());
	assert_eq!(
		Envelope::from_json(envelope_array.to_string().as_bytes()),
		Err(Error::Envelope)
	);

	let (_, target) = ephemeral().new_target(SHARE_POST, &[0; 32]).unwrap();
	let signed: Value = serde_json::from_str(&target.to_json()).unwrap();
	let t = &signed["target"];
	let k = &t["key"];
	let key_array = serde_json::json!([k["alg"], k["kty"], k["pub"]]);
	let target_with_key_array = serde_json::json!({
		"context": t["context"], "key": key_array,
		"manifest_hash": t["manifest_hash"]
	});
	let target_array =
		serde_json::json!([t["context"], key_array, t["manifest_hash"]]);
	for bad in [
		serde_json::json!([signed["signature"], target_array]),
		serde_json::json!({"signature": signed["signature"], "target": target_array}),
		serde_json::json!({
			"signature": signed["signature"], "target": target_with_key_array
		}),
	] {
		assert_eq!(
			SignedTarget::from_json(bad.to_string().as_bytes()),
			Err(Error::Target),
			"{bad:.60}"
		);
	}
}

#[test]
fn app_contexts_reject_empty_labels_other_characters_and_qos_labels() {
	for label in ["", "Example", "a b", "a:b", "qos/manifest-approval/v1"] {
		assert_eq!(
			SignContext::<Quorum>::app(label).unwrap_err(),
			Error::AppLabel,
			"{label:?}"
		);
	}
}

#[test]
fn base64url_round_trips_every_tail_length_and_rejects_non_canonical_text() {
	let bytes: Vec<u8> = (0..=255).collect();
	for len in 0..=bytes.len() {
		let text = base64url::encode(&bytes[..len]);
		assert_eq!(text.len(), len.div_ceil(3) * 4 - (3 - len % 3) % 3);
		assert_eq!(base64url::decode(&text).unwrap(), &bytes[..len]);
	}
	assert_eq!(base64url::encode(b"\xfb\xff"), "-_8");
	for text in ["A", "AAAAA", "AB", "AAB", "AA==", "AA AA", "AA+/", "AAA="] {
		assert_eq!(base64url::decode(text), Err(Error::Base64Url), "{text:?}");
	}
}
