//! Key forwarding of a v3 manifest.

use std::{
	io::{BufRead, BufReader, Read, Write},
	net::TcpListener,
	path::Path,
	process::Command,
};

use integration::{
	LOCAL_HOST, QOS_CLIENT_PATH,
	hosted_enclave::{
		HostedEnclave, PIVOT, ShareHolder, TARGET_LIFETIME_MS, approve,
		fresh_dir, ml_dsa_quorum_key_id, operator, p256_quorum_key_id,
		v3_manifest,
	},
};
use qos_core::{
	handles::ephemeral_auth_seed_path,
	protocol::{
		ProtocolError, ProtocolPhase,
		msg::{ProtocolMsg, ProtocolMsgEncoding},
		services::boot::{
			AnyKeyId, ManifestV3, Transport, VersionedManifestEnvelope,
			WorkloadsV3,
		},
	},
};
use qos_hex::base64url;
use qos_key_set::{
	EphemeralKeyId, EphemeralKeys, QuorumKeyId, SignedTarget, TypedKeyId,
	VerifyingKey, domain::KEY_FORWARD, seed::EphemeralSeed,
};
use qos_nsm::{
	mock::MockNsm, nitro::unsafe_attestation_doc_from_der, types::NsmResponse,
};

const QUORUM_SEED: [u8; 32] = [9; 32];

fn other_auth_key() -> EphemeralKeys {
	let seed = format!("eph-seed-v1:{}", qos_hex::encode(&[7; 32]));
	EphemeralKeys::from_seed(EphemeralSeed::from_file_contents(&seed).unwrap())
		.unwrap()
}

fn quorum_key_ids() -> [(&'static str, AnyKeyId<QuorumKeyId>); 2] {
	[
		("ml-dsa-87", ml_dsa_quorum_key_id(QUORUM_SEED)),
		("p256", p256_quorum_key_id(QUORUM_SEED)),
	]
}

fn manifest(
	quorum_key: AnyKeyId<QuorumKeyId>,
	nonce: u32,
	share_post_transport: Transport,
	key_forward_transport: Transport,
) -> ManifestV3 {
	v3_manifest(
		quorum_key,
		nonce,
		(2..=3)
			.map(|byte| AnyKeyId::MlDsa87(operator(byte).auth_key().id()))
			.collect(),
		share_post_transport,
		key_forward_transport,
	)
}

fn envelope(
	quorum_key: AnyKeyId<QuorumKeyId>,
	nonce: u32,
	share_post_transport: Transport,
	key_forward_transport: Transport,
) -> VersionedManifestEnvelope {
	VersionedManifestEnvelope::V3(approve(
		manifest(
			quorum_key,
			nonce,
			share_post_transport,
			key_forward_transport,
		),
		QUORUM_SEED,
	))
}

fn ml_kem_envelope(
	quorum_key: AnyKeyId<QuorumKeyId>,
) -> VersionedManifestEnvelope {
	envelope(
		quorum_key,
		1,
		Transport::MlKem1024P384 {},
		Transport::MlKem1024P384 {},
	)
}

#[derive(Clone)]
struct Forward {
	document: Vec<u8>,
	auth_key: String,
	target: Option<String>,
}

async fn start(name: &str) -> HostedEnclave {
	let nsm = (0..4).fold(MockNsm::new(), |nsm, i| {
		nsm.with_pcr(i, vec![u8::try_from(i).unwrap(); 48])
	});
	HostedEnclave::start_in_fresh_dir(format!("/tmp/key-forward-{name}"), nsm)
		.await
}

async fn provisioned(
	name: &str,
	quorum_key: AnyKeyId<QuorumKeyId>,
	key_forward_transport: Transport,
) -> HostedEnclave {
	let enclave = start(name).await;
	let envelope = envelope(
		quorum_key,
		1,
		Transport::MlKem1024P384 {},
		key_forward_transport,
	);
	let manifest_hash = envelope.manifest_hash();
	let response = enclave.send(&ProtocolMsg::BootStandardRequest {
		manifest_envelope: Box::new(envelope),
		pivot: PIVOT.to_vec(),
	});
	assert!(
		matches!(response, ProtocolMsg::BootStandardAuthResponse { .. }),
		"{response:?}"
	);
	let shares =
		qos_crypto::shamir::shares_generate(&QUORUM_SEED, 2, 2).unwrap();
	for (byte, share) in (2..=3).zip(&shares) {
		enclave.post_share(
			&ShareHolder::MlDsa87(operator(byte)),
			&manifest_hash,
			share,
		);
	}
	assert_eq!(enclave.phase(), ProtocolPhase::QuorumKeyProvisioned);
	enclave
}

fn boot_key_forward(
	enclave: &HostedEnclave,
	envelope: &VersionedManifestEnvelope,
) -> Forward {
	let ProtocolMsg::BootKeyForwardAuthResponse {
		nsm_response: NsmResponse::Attestation { document },
		ephemeral_auth_key,
		target,
	} = enclave.send(&ProtocolMsg::BootKeyForwardRequest {
		manifest_envelope: Box::new(envelope.clone()),
		pivot: PIVOT.to_vec(),
	})
	else {
		panic!("unexpected boot key forward response");
	};
	assert!(!enclave.ephemeral_file.exists());
	assert!(!ephemeral_auth_seed_path(&enclave.ephemeral_file).exists());
	Forward { document, auth_key: ephemeral_auth_key, target }
}

fn export(
	enclave: &HostedEnclave,
	envelope: &VersionedManifestEnvelope,
	forward: Forward,
) -> ProtocolMsg {
	let manifest_envelope = Box::new(envelope.clone());
	let cose_sign1_attestation_doc = forward.document;
	enclave.send(&match forward.target {
		Some(target) => ProtocolMsg::ExportKeyToTargetRequest {
			manifest_envelope,
			cose_sign1_attestation_doc,
			ephemeral_auth_key: forward.auth_key,
			target,
		},
		None => ProtocolMsg::ExportKeyRequest {
			manifest_envelope,
			cose_sign1_attestation_doc,
		},
	})
}

fn inject(enclave: &HostedEnclave, exported: ProtocolMsg) -> ProtocolMsg {
	let ProtocolMsg::ExportKeyResponse { encrypted_quorum_key, signature } =
		exported
	else {
		panic!("unexpected export key response {exported:?}");
	};
	assert_eq!(signature, Vec::<u8>::new());
	enclave.send(&ProtocolMsg::InjectKeyRequest {
		encrypted_quorum_key,
		signature,
	})
}

#[tokio::test(flavor = "multi_thread")]
async fn ml_kem_key_forward_provisions_the_new_enclave() {
	for (name, quorum_key) in quorum_key_ids() {
		let old_enclave = provisioned(
			&format!("original-{name}"),
			quorum_key,
			Transport::MlKem1024P384 {},
		)
		.await;
		let mut renamed = manifest(
			quorum_key,
			2,
			Transport::MlKem1024P384 {},
			Transport::MlKem1024P384 {},
		);
		renamed.workloads = WorkloadsV3::single_pivot(
			"renamed".to_owned().try_into().unwrap(),
			renamed.workloads.pivot().clone(),
		);
		for (case, envelope) in [
			(
				"renamed",
				VersionedManifestEnvelope::V3(approve(renamed, QUORUM_SEED)),
			),
			("same-manifest", ml_kem_envelope(quorum_key)),
			(
				"p256-share-post",
				envelope(
					quorum_key,
					2,
					Transport::P256 {},
					Transport::MlKem1024P384 {},
				),
			),
		] {
			let new_enclave = start(&format!("new-{name}-{case}")).await;
			let forward = boot_key_forward(&new_enclave, &envelope);
			assert_eq!(
				inject(&new_enclave, export(&old_enclave, &envelope, forward)),
				ProtocolMsg::InjectKeyResponse,
				"{name} {case}"
			);
			assert_eq!(
				new_enclave.phase(),
				ProtocolPhase::QuorumKeyProvisioned
			);
			assert_eq!(
				std::fs::read_to_string(&new_enclave.quorum_file).unwrap(),
				qos_hex::encode(&QUORUM_SEED),
				"{name} {case}"
			);
		}
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retried_boot_key_forward_returns_the_same_target() {
	let [(name, quorum_key), _] = quorum_key_ids();
	let old_enclave = provisioned(
		&format!("original-retry-{name}"),
		quorum_key,
		Transport::MlKem1024P384 {},
	)
	.await;
	let new_enclave = start(&format!("new-retry-{name}")).await;
	let booted = ml_kem_envelope(quorum_key);
	let lost = boot_key_forward(&new_enclave, &booted);
	let retried = boot_key_forward(&new_enclave, &booted);
	assert_eq!(retried.auth_key, lost.auth_key);
	assert_eq!(retried.target, lost.target);
	assert!(retried.target.is_some());

	let other = envelope(
		quorum_key,
		2,
		Transport::MlKem1024P384 {},
		Transport::MlKem1024P384 {},
	);
	assert_eq!(
		new_enclave.send(&ProtocolMsg::BootKeyForwardRequest {
			manifest_envelope: Box::new(other),
			pivot: PIVOT.to_vec(),
		}),
		ProtocolMsg::ProtocolErrorResponse(
			ProtocolError::KeyForwardBootMismatch
		)
	);
	assert_eq!(new_enclave.phase(), ProtocolPhase::WaitingForForwardedKey);

	assert_eq!(
		inject(&new_enclave, export(&old_enclave, &booted, retried)),
		ProtocolMsg::InjectKeyResponse
	);
	assert_eq!(new_enclave.phase(), ProtocolPhase::QuorumKeyProvisioned);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retried_boot_key_forward_returns_no_target_once_it_expires() {
	let [(name, quorum_key), _] = quorum_key_ids();
	let new_enclave = start(&format!("new-expired-{name}")).await;
	let booted = ml_kem_envelope(quorum_key);
	let lost = boot_key_forward(&new_enclave, &booted);
	new_enclave.clock.advance(TARGET_LIFETIME_MS - 1);
	assert_eq!(boot_key_forward(&new_enclave, &booted).target, lost.target);

	new_enclave.clock.advance(1);
	let retried = boot_key_forward(&new_enclave, &booted);
	assert_eq!(retried.auth_key, lost.auth_key);
	assert_eq!(retried.target, None);
	assert_eq!(new_enclave.phase(), ProtocolPhase::WaitingForForwardedKey);
}

#[tokio::test(flavor = "multi_thread")]
async fn key_forward_rejects_invalid_targets_and_envelopes() {
	type Case = fn(
		&HostedEnclave,
		&HostedEnclave,
		&VersionedManifestEnvelope,
	) -> ProtocolMsg;
	let cases: [(&str, Case, ProtocolError); 5] = [
		(
			"wrong-attested-id",
			|old_enclave, new_enclave, envelope| {
				let mut forward = boot_key_forward(new_enclave, envelope);
				forward.auth_key =
					base64url::encode(&other_auth_key().auth_key().to_cbor());
				export(old_enclave, envelope, forward)
			},
			ProtocolError::KeyForwardAuthKeyMismatch,
		),
		(
			"bad-target-signature",
			|old_enclave, new_enclave, envelope| {
				let mut forward = boot_key_forward(new_enclave, envelope);
				let (_, target) = other_auth_key()
					.new_target(KEY_FORWARD, &envelope.manifest_hash())
					.unwrap();
				forward.target = Some(base64url::encode(&target.to_cbor()));
				export(old_enclave, envelope, forward)
			},
			ProtocolError::InvalidKeyForwardTargetSignature,
		),
		(
			"mismatched-transport",
			|old_enclave, new_enclave, _| {
				let envelope = envelope(
					quorum_key_ids()[0].1,
					2,
					Transport::MlKem1024P384 {},
					Transport::P256 {},
				);
				let forward = boot_key_forward(new_enclave, &envelope);
				export(old_enclave, &envelope, forward)
			},
			ProtocolError::KeyForwardTransportMismatch,
		),
		(
			"tampered-envelope",
			|old_enclave, new_enclave, envelope| {
				let forward = boot_key_forward(new_enclave, envelope);
				let ProtocolMsg::ExportKeyResponse {
					mut encrypted_quorum_key,
					signature,
				} = export(old_enclave, envelope, forward)
				else {
					panic!("unexpected export key response");
				};
				let last = encrypted_quorum_key.len() - 3;
				encrypted_quorum_key[last] ^= 1;
				inject(
					new_enclave,
					ProtocolMsg::ExportKeyResponse {
						encrypted_quorum_key,
						signature,
					},
				)
			},
			ProtocolError::DecryptionFailed,
		),
		(
			"reused-target",
			|old_enclave, new_enclave, envelope| {
				let forward = boot_key_forward(new_enclave, envelope);
				let second = forward.clone();
				let first = export(old_enclave, envelope, forward);
				let second = export(old_enclave, envelope, second);
				assert_eq!(
					inject(new_enclave, first),
					ProtocolMsg::InjectKeyResponse
				);
				std::fs::remove_file(&new_enclave.quorum_file).unwrap();
				inject(new_enclave, second)
			},
			ProtocolError::NoMatchingRoute(ProtocolPhase::QuorumKeyProvisioned),
		),
	];

	let (_, quorum_key) = quorum_key_ids()[0];
	let old_enclave = provisioned(
		"refused-original",
		quorum_key,
		Transport::MlKem1024P384 {},
	)
	.await;
	let envelope = ml_kem_envelope(quorum_key);
	for (name, case, error) in cases {
		let new_enclave = start(&format!("refused-{name}")).await;
		assert_eq!(
			case(&old_enclave, &new_enclave, &envelope),
			ProtocolMsg::ProtocolErrorResponse(error),
			"{name}"
		);
		assert!(!new_enclave.quorum_file.exists(), "{name}");
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn new_enclave_refuses_a_seed_that_does_not_derive_the_pinned_key() {
	for (name, quorum_key) in quorum_key_ids() {
		let new_enclave = start(&format!("wrong-seed-{name}")).await;
		let manifest = ml_kem_envelope(quorum_key);
		let forward = boot_key_forward(&new_enclave, &manifest);
		let target = SignedTarget::from_cbor(
			&base64url::decode(&forward.target.unwrap()).unwrap(),
		)
		.unwrap();
		let doc = unsafe_attestation_doc_from_der(&forward.document).unwrap();
		let auth_id =
			EphemeralKeyId::from_cbor(&doc.public_key.unwrap()).unwrap();
		let key = VerifyingKey::from_pinned(
			&auth_id,
			&base64url::decode(&forward.auth_key).unwrap(),
		)
		.unwrap();
		let target = target
			.verify(&key, KEY_FORWARD, &manifest.manifest_hash())
			.unwrap();
		let encrypted_quorum_key = target.encrypt(&[42; 32]).unwrap().to_cbor();
		let response = new_enclave.send(&ProtocolMsg::InjectKeyRequest {
			encrypted_quorum_key,
			signature: vec![],
		});
		assert_eq!(
			response,
			ProtocolMsg::ProtocolErrorResponse(ProtocolError::WrongQuorumKey)
		);
		assert!(!new_enclave.quorum_file.exists());
		assert_eq!(new_enclave.phase(), ProtocolPhase::UnrecoverableError);
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn v3_p256_forward_delivers_the_pinned_seed_without_a_signature() {
	let id = p256_quorum_key_id(QUORUM_SEED);
	let old = provisioned("p256-old", id, Transport::P256 {}).await;
	let new = start("p256-new").await;
	let manifest =
		envelope(id, 1, Transport::MlKem1024P384 {}, Transport::P256 {});
	let forward = boot_key_forward(&new, &manifest);
	assert_eq!(
		inject(&new, export(&old, &manifest, forward)),
		ProtocolMsg::InjectKeyResponse
	);
	assert_eq!(
		std::fs::read_to_string(&new.quorum_file).unwrap(),
		qos_hex::encode(&QUORUM_SEED)
	);
}

#[test]
fn key_forward_commands_refuse_one_target_path_without_the_other() {
	for (command, required, flag) in [
		("boot-key-fwd", "--pivot-path", "--ephemeral-auth-key-path"),
		(
			"export-key",
			"--encrypted-quorum-key-path",
			"--key-forward-target-path",
		),
	] {
		let output = Command::new(QOS_CLIENT_PATH)
			.arg(command)
			.args(["--manifest-envelope-path", "/tmp/unused"])
			.args(["--attestation-doc-path", "/tmp/unused"])
			.args([required, "/tmp/unused", flag, "/tmp/unused"])
			.args(["--host-ip", LOCAL_HOST, "--host-port", "1"])
			.output()
			.unwrap();
		assert_eq!(output.status.code(), Some(1), "{output:?}");
		assert!(
			String::from_utf8_lossy(&output.stdout)
				.contains("MissingKeyForwardTargetPaths"),
			"{output:?}"
		);
	}
}

#[test]
fn boot_key_fwd_refuses_an_ml_kem_response_without_a_target() {
	let tmp = fresh_dir("/tmp/boot-key-fwd-no-target".to_string());
	let tmp = Path::new(&*tmp);
	let envelope_path = tmp.join("manifest_envelope");
	let envelope = ml_kem_envelope(p256_quorum_key_id(QUORUM_SEED));
	std::fs::write(&envelope_path, envelope.to_storage_vec().unwrap()).unwrap();
	let pivot = tmp.join("pivot");
	std::fs::write(&pivot, PIVOT).unwrap();
	let outputs =
		["attestation_doc", "auth_key", "target"].map(|name| tmp.join(name));
	let nsm_response = NsmResponse::Attestation { document: vec![1, 2, 3] };

	for response in [
		ProtocolMsg::BootKeyForwardResponse {
			nsm_response: nsm_response.clone(),
		},
		ProtocolMsg::BootKeyForwardAuthResponse {
			nsm_response: nsm_response.clone(),
			ephemeral_auth_key: base64url::encode(
				&other_auth_key().auth_key().to_cbor(),
			),
			target: None,
		},
	] {
		let listener = TcpListener::bind((LOCAL_HOST, 0)).unwrap();
		let port = listener.local_addr().unwrap().port().to_string();
		std::thread::spawn(move || {
			let (mut stream, _) = listener.accept().unwrap();
			let mut reader = BufReader::new(stream.try_clone().unwrap());
			let mut content_length = 0;
			loop {
				let mut line = String::new();
				reader.read_line(&mut line).unwrap();
				if let Some(length) =
					line.to_ascii_lowercase().strip_prefix("content-length:")
				{
					content_length = length.trim().parse().unwrap();
				}
				if line == "\r\n" {
					break;
				}
			}
			reader.read_exact(&mut vec![0; content_length]).unwrap();
			let body = response.to_wire(ProtocolMsgEncoding::Json).unwrap();
			write!(
				stream,
				"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
				body.len()
			)
			.unwrap();
			stream.write_all(&body).unwrap();
		});
		let output = Command::new(QOS_CLIENT_PATH)
			.args(["boot-key-fwd", "--manifest-envelope-path"])
			.arg(&envelope_path)
			.arg("--pivot-path")
			.arg(&pivot)
			.arg("--attestation-doc-path")
			.arg(&outputs[0])
			.arg("--ephemeral-auth-key-path")
			.arg(&outputs[1])
			.arg("--key-forward-target-path")
			.arg(&outputs[2])
			.args(["--host-ip", LOCAL_HOST, "--host-port", &port])
			.output()
			.unwrap();
		assert_eq!(output.status.code(), Some(1), "{output:?}");
		assert!(
			String::from_utf8_lossy(&output.stdout)
				.contains("MissingKeyForwardTarget"),
			"{output:?}"
		);
		assert!(outputs.iter().all(|path| !path.exists()), "{output:?}");
	}
}
