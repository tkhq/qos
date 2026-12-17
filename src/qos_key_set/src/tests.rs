//! QOS envelope vector with a fixed recipient seed.

use crate::{
	CoseKey, Envelope, Error, OneTimeDecryptionKey, OneTimeTargetKeyId,
	TypedKeyId,
	domain::{KEY_FORWARD, SHARE_POST},
};
use qos_crypto::hpke::DecapsulationKey;
use serde_json::Value;

fn hex(value: &Value) -> Vec<u8> {
	qos_encoding::hex::decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn qos_envelope_matches_the_spec() {
	let v: Value =
		serde_json::from_str(include_str!("../vectors.json")).unwrap();
	let target = &v["one_time_target_key"];
	let seed = hex(&target["seed"]).try_into().unwrap();
	let kid = OneTimeTargetKeyId::from_cbor(&hex(&target["key_id"])).unwrap();
	let public_key = DecapsulationKey::from_seed(&seed).unwrap().public_key();
	assert_eq!(
		CoseKey::MlKem1024P384Hpke(public_key).to_cbor(),
		hex(&target["public_key_record"])
	);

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
		let key = DecapsulationKey::from_seed(&seed).unwrap();
		OneTimeDecryptionKey::new(key, kid, domain, aad.clone())
			.decrypt(&envelope)
	};
	assert_eq!(decrypt(SHARE_POST).unwrap().as_slice(), plaintext);
	assert_eq!(decrypt(KEY_FORWARD), Err(Error::Decryption));
}
