//! Booting a v3 manifest that declares app keys: once the share holders
//! provision the quorum seed, the enclave writes one seed file per declared
//! app key instead of the quorum key file, and attests the app public keys.

use integration::hosted_enclave::{
	HostedEnclave, PIVOT, ShareHolder, approve, ml_dsa_quorum_key, operator,
	v3_manifest,
};
use qos_core::protocol::{
	ProtocolPhase,
	msg::ProtocolMsg,
	services::{
		app_keys::{AppPublicKey, app_key_file_name, app_keys_commitment},
		boot::{
			AnyKeyId, AppKeyKind, AppKeyV3, Transport,
			VersionedManifestEnvelope,
		},
	},
};
use qos_hex::base64url;
use qos_key_set::{
	AppDecryptionKey, AppEncryptionKey, AppKeyId, AppSigningKeys, VerifyingKey,
	domain::{AppEncryptionDomain, SigningDomain},
	seed::QuorumSeed,
};
use qos_nsm::{
	mock::MockNsm, nitro::unsafe_attestation_doc_from_der, types::NsmResponse,
};

const QUORUM_SEED: [u8; 32] = [9; 32];
const RECEIPT: SigningDomain<AppKeyId> = SigningDomain::app("app/receipt/v1");
const REQUEST: AppEncryptionDomain = AppEncryptionDomain::new("app/request/v1");

fn app_key(name: &str, kind: AppKeyKind) -> AppKeyV3 {
	AppKeyV3 { name: name.parse().unwrap(), kind }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_provisioned_enclave_hands_the_pivot_only_its_declared_app_keys() {
	let enclave = HostedEnclave::start_in_fresh_dir(
		"/tmp/app-keys-boot".to_string(),
		MockNsm::new(),
	)
	.await;
	let holders =
		[ShareHolder::MlDsa87(operator(2)), ShareHolder::MlDsa87(operator(3))];
	let quorum_key = ml_dsa_quorum_key(QUORUM_SEED);
	let mut manifest = v3_manifest(
		AnyKeyId::MlDsa87(quorum_key.id()),
		1,
		holders.iter().map(ShareHolder::id).collect(),
		Transport::MlKem1024P384 {},
		Transport::MlKem1024P384 {},
	);
	let declared = vec![
		app_key("inbox", AppKeyKind::Encryption),
		app_key("signer", AppKeyKind::Signing),
	];
	manifest.app_keys.clone_from(&declared);
	let envelope = approve(manifest, QUORUM_SEED);
	let manifest_hash = envelope.manifest.manifest_hash();
	let response = enclave.send(&ProtocolMsg::BootStandardRequest {
		manifest_envelope: Box::new(VersionedManifestEnvelope::V3(envelope)),
		pivot: PIVOT.to_vec(),
	});
	assert!(
		matches!(response, ProtocolMsg::BootStandardAuthResponse { .. }),
		"{response:?}"
	);

	// The share holders provision the quorum seed.
	let shares =
		qos_crypto::shamir::shares_generate(&QUORUM_SEED, 2, 2).unwrap();
	for (holder, share) in holders.iter().zip(&shares) {
		enclave.post_share(holder, &manifest_hash, share);
	}
	assert_eq!(enclave.phase(), ProtocolPhase::QuorumKeyProvisioned);

	// The pivot finds one seed file per declared key and no quorum key.
	assert!(!enclave.quorum_file.exists());
	let dir = enclave.quorum_file.with_file_name("app_keys");
	let mut files: Vec<_> = std::fs::read_dir(&dir)
		.unwrap()
		.map(|entry| entry.unwrap().file_name().into_string().unwrap())
		.collect();
	files.sort();
	assert_eq!(files, ["inbox.encryption.seed", "signer.signing.seed"]);
	let file =
		|key: &AppKeyV3| dir.join(app_key_file_name(&key.name, key.kind));
	let pivot_inbox =
		AppDecryptionKey::from_seed_file(file(&declared[0])).unwrap();
	let pivot_signer =
		AppSigningKeys::from_seed_file(file(&declared[1])).unwrap();

	// They are the keys the quorum seed derives for these names.
	let quorum_seed =
		QuorumSeed::from_file_contents(&qos_hex::encode(&QUORUM_SEED)).unwrap();
	let expected_signer = AppSigningKeys::from_seed(
		quorum_seed.app_signing_seed(&declared[1].name).unwrap(),
	);
	assert_eq!(pivot_signer.public_key(), expected_signer.public_key());

	// A client checks the attested app keys against the manifest hash.
	let ProtocolMsg::AppKeysResponse {
		nsm_response: NsmResponse::Attestation { document },
		app_keys,
	} = enclave.send(&ProtocolMsg::AppKeysRequest)
	else {
		panic!("unexpected app keys response");
	};
	let document = unsafe_attestation_doc_from_der(&document).unwrap();
	assert_eq!(document.user_data.unwrap().to_vec(), manifest_hash);
	assert_eq!(
		document.nonce.unwrap().to_vec(),
		app_keys_commitment(&manifest_hash, &app_keys)
	);
	let [inbox, signer]: [AppPublicKey; 2] = app_keys.try_into().unwrap();
	assert_eq!(
		(inbox.name.as_str(), inbox.kind),
		("inbox", AppKeyKind::Encryption)
	);
	assert_eq!(
		(signer.name.as_str(), signer.kind),
		("signer", AppKeyKind::Signing)
	);

	let client_signer = VerifyingKey::from_pinned(
		&signer.key_id.parse().unwrap(),
		&base64url::decode(&signer.key).unwrap(),
	)
	.unwrap();
	let receipt = pivot_signer.sign(RECEIPT, b"receipt").unwrap();
	assert_eq!(client_signer.verify(RECEIPT, b"receipt", &receipt), Ok(()));

	let client_inbox = AppEncryptionKey::from_pinned(
		&inbox.key_id.parse().unwrap(),
		&base64url::decode(&inbox.key).unwrap(),
	)
	.unwrap();
	let request = client_inbox.encrypt(REQUEST, b"aad", b"request").unwrap();
	assert_eq!(
		pivot_inbox.decrypt(REQUEST, b"aad", &request).unwrap().as_slice(),
		b"request"
	);
}
