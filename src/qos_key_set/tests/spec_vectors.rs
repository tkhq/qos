//! Every vector in vectors.json.

use qos_key_set::{
	Error, Jwk, KeyId, base64url, context,
	derive::{Label, derive},
	hpke::DecapsulationKey,
	ml_dsa::{self, SigningKey},
	seed::{EphemeralSeed, QuorumSeed},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn vectors() -> Value {
	serde_json::from_str(include_str!("../vectors.json")).unwrap()
}

fn hex(value: &Value) -> Vec<u8> {
	qos_hex::decode(value.as_str().unwrap()).unwrap()
}

fn jwk(entry: &Value) -> Jwk {
	let id: KeyId = entry["key_id"].as_str().unwrap().parse().unwrap();
	Jwk::parse(entry["jwk"].as_str().unwrap().as_bytes(), &id).unwrap()
}

fn signing_key(label: Label) -> SigningKey {
	let seed = hex(&vectors()["derivation"]["seed"]).try_into().unwrap();
	SigningKey::from_xi(&derive(&seed, label).unwrap()).unwrap()
}

fn signature_bytes(jws: &str) -> Vec<u8> {
	base64url::decode(jws.split_once("..").unwrap().1).unwrap()
}

fn header(ctx: &str, key: &Jwk) -> String {
	let kid = base64url::encode(key.key_id().digest());
	qos_json::to_string(&json!({"alg": "ML-DSA-87", "crit": ["ctx"], "ctx": ctx, "kid": kid, "typ": "qos-sig"})).unwrap()
}

fn signing_input(ctx: &str, key: &Jwk, msg: &[u8]) -> String {
	format!(
		"{}.{}",
		base64url::encode(header(ctx, key).as_bytes()),
		base64url::encode(msg)
	)
}

#[test]
fn signing_keys_from_fixed_seeds_reproduce_their_jwks_and_ids() {
	let v = vectors();
	for (name, label, sha) in [
		(
			"quorum",
			Label::QuorumMlDsa87,
			"8801144ec395dc135d9dbf464d252d98b180ac7ae8ce6bbe4f02172ab174a1cf",
		),
		(
			"ephemeral",
			Label::EphemeralMlDsa87,
			"a4a2595baa0c9e691c3238581f8dc90bd409ba4dd2eb8cadf71726b7e9087c7e",
		),
	] {
		let entry = &v["signing_keys"][name];
		let key = signing_key(label).public_jwk();
		assert_eq!(key.to_json(), entry["jwk"].as_str().unwrap());
		assert_eq!(key.to_json().len(), 3496);
		assert_eq!(key.key_id().to_string(), entry["key_id"].as_str().unwrap());
		assert_eq!(qos_hex::encode(&Sha256::digest(key.public_key())), sha);
		assert_eq!(jwk(entry), key);
	}
}

#[test]
fn one_time_target_key_reproduces_its_jwk_and_id() {
	let entry = &vectors()["one_time_target_key"];
	let key = DecapsulationKey::from_bytes(&hex(&entry["decapsulation_key"]))
		.unwrap()
		.public_jwk();
	assert_eq!(key.to_json(), entry["jwk"].as_str().unwrap());
	assert_eq!(key.to_json().len(), 2142);
	assert_eq!(
		key.key_id().to_string(),
		"ml-kem-1024:Q3AnwnpRwPivGLoK2XuMtd3KbRtpEQEUecEW9iTv_4U"
	);
	assert_eq!(
		qos_hex::encode(&Sha256::digest(key.public_key())),
		"b88cea32bb54ed0f4224e9a3d9256a636505c22e339d1e1dbba7307a82823bc0"
	);
}

#[test]
fn decapsulation_key_with_a_changed_ek_hash_is_refused() {
	let mut bytes = hex(&vectors()["one_time_target_key"]["decapsulation_key"]);
	bytes[3104] ^= 1;
	assert_eq!(
		DecapsulationKey::from_bytes(&bytes).unwrap_err(),
		Error::PublicKey
	);
}

#[test]
fn signature_vector_verifies_and_rejects_each_change() {
	let v = &vectors()["signature"];
	let quorum = signing_key(Label::QuorumMlDsa87).public_jwk();
	let ephemeral = signing_key(Label::EphemeralMlDsa87).public_jwk();
	let jws = v["jws"].as_str().unwrap();
	let msg = v["message"].as_str().unwrap().as_bytes();
	assert_eq!(v["context"], context::KEY_FORWARD_AUTH.label());
	assert_eq!(
		header(context::KEY_FORWARD_AUTH.label(), &quorum),
		v["header"].as_str().unwrap()
	);
	let input = signing_input(context::KEY_FORWARD_AUTH.label(), &quorum, msg);
	assert_eq!(input, v["signing_input"].as_str().unwrap());
	assert_eq!(jws.len(), 6351);
	assert_eq!(
		qos_hex::encode(&Sha256::digest(jws)),
		"2e70c3969c162c1fc4580e701f297427101701d39c2bdc9322f5f6ef5937b2b1"
	);
	let sig = signature_bytes(jws);
	assert_eq!(
		qos_hex::encode(&Sha256::digest(&sig)),
		"e817d6f25e06dc451ce357427c4eda1d06ff3500f5b1b895e9c404b2cbf435d4"
	);
	assert_eq!(
		format!(
			"{}..{}",
			input.split_once('.').unwrap().0,
			base64url::encode(&sig)
		),
		jws
	);
	ml_dsa::verify(&quorum, input.as_bytes(), &sig).unwrap();

	for reject in v["rejects"].as_array().unwrap() {
		let key = if reject["key"] == "quorum" { &quorum } else { &ephemeral };
		let input = signing_input(
			reject["context"].as_str().unwrap(),
			key,
			reject["message"].as_str().unwrap().as_bytes(),
		);
		assert_eq!(
			ml_dsa::verify(key, input.as_bytes(), &sig),
			Err(Error::Signature),
			"{reject}"
		);
	}
}

#[test]
fn signed_target_vector_verifies_only_for_its_context() {
	let v = &vectors()["signed_target"];
	let ephemeral = signing_key(Label::EphemeralMlDsa87).public_jwk();
	let kem = jwk(&vectors()["one_time_target_key"]);
	let binding = hex(&v["binding"]);
	assert_eq!(
		binding,
		Sha256::digest(b"qos_key_set example manifest").to_vec()
	);
	let target_for = |ctx: &str| -> String {
		let key: Value = serde_json::from_str(&kem.to_json()).unwrap();
		qos_json::to_string(&json!({"context": ctx, "key": key, "manifest_hash": base64url::encode(&binding)})).unwrap()
	};
	let target = target_for(context::SHARE_POST.label());
	assert_eq!(target, v["target"].as_str().unwrap());
	assert_eq!(
		qos_hex::encode(&Sha256::digest(&target)),
		"cec52bc8c982f1ffede849b87b35d5ff2b1e7d944b09458ae71b4671e3cfcb34"
	);
	let jws = v["jws"].as_str().unwrap();
	assert_eq!(
		qos_hex::encode(&Sha256::digest(jws)),
		"3efd8322b69f6fc93bd1116a8760bb44a2fa58f7adcce11e34af55b78c74da62"
	);
	let sig = signature_bytes(jws);
	let input = signing_input(
		"qos/encryption-target/v1",
		&ephemeral,
		target.as_bytes(),
	);
	assert!(jws.starts_with(input.split_once('.').unwrap().0));
	ml_dsa::verify(&ephemeral, input.as_bytes(), &sig).unwrap();

	let other = target_for(v["rejected_context"].as_str().unwrap());
	let input =
		signing_input("qos/encryption-target/v1", &ephemeral, other.as_bytes());
	assert_eq!(
		ml_dsa::verify(&ephemeral, input.as_bytes(), &sig),
		Err(Error::Signature)
	);
}

#[test]
fn envelope_vector_opens_and_a_changed_enc_does_not() {
	let v = vectors();
	let kem = &v["one_time_target_key"];
	let key =
		DecapsulationKey::from_bytes(&hex(&kem["decapsulation_key"])).unwrap();
	let kid = base64url::encode(key.public_jwk().key_id().digest());
	let info = qos_json::to_string(&json!([
		"qos_key_set/v1/envelope",
		"QOS-HPKE-ML-KEM-1024",
		kid,
		context::SHARE_POST.label()
	]))
	.unwrap();
	assert_eq!(info, v["envelope_inputs"]["info"].as_str().unwrap());
	let ephemeral_id =
		signing_key(Label::EphemeralMlDsa87).public_jwk().key_id().to_string();
	let aad = [hex(&v["signed_target"]["binding"]), ephemeral_id.into_bytes()]
		.concat();
	assert_eq!(aad, hex(&v["envelope_inputs"]["aad"]));

	let e = &v["envelope"];
	assert_eq!(hex(&e["aad"]), aad);
	let envelope: Value =
		serde_json::from_str(e["envelope"].as_str().unwrap()).unwrap();
	assert_eq!(envelope["alg"], "QOS-HPKE-ML-KEM-1024");
	assert_eq!(envelope["kid"], kid);
	let mut enc = base64url::decode(envelope["enc"].as_str().unwrap()).unwrap();
	let ciphertext =
		base64url::decode(envelope["ciphertext"].as_str().unwrap()).unwrap();
	let plaintext = key.open(&enc, info.as_bytes(), &aad, &ciphertext).unwrap();
	assert_eq!(
		plaintext.as_slice(),
		e["plaintext"].as_str().unwrap().as_bytes()
	);

	enc[0] ^= 1;
	assert_eq!(
		key.open(&enc, info.as_bytes(), &aad, &ciphertext),
		Err(Error::Decryption)
	);
}

#[test]
fn seed_file_vectors_accept_and_reject() {
	for case in vectors()["seed_files"].as_array().unwrap() {
		let input = case["input"].as_str().unwrap();
		let accepted = match case["kind"].as_str().unwrap() {
			"ephemeral" => {
				EphemeralSeed::from_file_contents(input).map(|s| *s.as_bytes())
			}
			"quorum" => {
				QuorumSeed::from_file_contents(input).map(|s| *s.as_bytes())
			}
			kind => panic!("unknown seed kind {kind}"),
		};
		if case["accept"].as_bool().unwrap() {
			assert_eq!(
				accepted,
				Ok(core::array::from_fn(|i| u8::try_from(i).unwrap())),
				"{input:?}"
			);
		} else {
			assert_eq!(accepted, Err(Error::SeedFile), "{input:?}");
		}
	}
}

#[test]
fn base64url_vectors_accept_only_the_canonical_form() {
	for case in vectors()["base64url"].as_array().unwrap() {
		let input = case["input"].as_str().unwrap();
		match case["bytes"].as_str() {
			Some(bytes) => {
				let decoded = base64url::decode(input).unwrap();
				assert_eq!(qos_hex::encode(&decoded), bytes);
				assert_eq!(base64url::encode(&decoded), input);
			}
			None => assert_eq!(
				base64url::decode(input),
				Err(Error::Base64Url),
				"{input:?}"
			),
		}
	}
}

#[test]
fn key_id_text_round_trips_and_rejects_other_forms() {
	let text = "ml-dsa-87:tg94trTeZhX9dBufGJa0hHuXoQXb5R_1P3tuhDlKtGs";
	assert_eq!(text.parse::<KeyId>().unwrap().to_string(), text);
	for bad in [
		"ml-dsa-87:tg94trTeZhX9dBufGJa0hHuXoQXb5R_1P3tuhDlKtG",
		"ml-dsa-87:tg94trTeZhX9dBufGJa0hHuXoQXb5R_1P3tuhDlKtGs=",
		"ML-DSA-87:tg94trTeZhX9dBufGJa0hHuXoQXb5R_1P3tuhDlKtGs",
		"tg94trTeZhX9dBufGJa0hHuXoQXb5R_1P3tuhDlKtGs",
	] {
		assert_eq!(bad.parse::<KeyId>(), Err(Error::KeyId), "{bad}");
	}
}
