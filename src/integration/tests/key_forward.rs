//! Key forwarding of a v3 manifest whose `key_forward_transport` is
//! `hpkeMlKem1024EphMlDsa87`: the new enclave returns a one-time
//! target signed by its setup auth key, the old enclave makes the sender
//! checks and seals the quorum seed to it, and the new enclave opens it once.

use std::{
	io::{BufRead, BufReader, Read, Write},
	net::TcpListener,
	ops::Deref,
	path::Path,
	process::Command,
};

use integration::{
	LOCAL_HOST, QOS_CLIENT_PATH,
	hosted_enclave::{
		HostedEnclave, PIVOT, ShareHolder, approve, fresh_dir,
		ml_dsa_quorum_key, operator, p256_quorum_key_id, v3_manifest,
	},
};
use qos_core::protocol::{
	ProtocolError, ProtocolPhase,
	msg::{ProtocolMsg, ProtocolMsgEncoding},
	services::boot::{
		AnyKeyId, Transport, VersionedManifestEnvelope, WorkloadsV3,
	},
};
use qos_key_set::{
	EphemeralKeys, QuorumKeyId, base64url,
	domain::{EncryptionDomain, KEY_FORWARD, SHARE_POST},
	seed::EphemeralSeed,
};
use qos_nsm::{
	mock::{MockClock, MockNsm},
	types::NsmResponse,
};

const QUORUM_SEED: [u8; 32] = [9; 32];
const TARGET_LIFETIME_MS: u64 = 3 * 60 * 60 * 1000;

fn other_auth_key() -> EphemeralKeys {
	let seed = format!("eph-seed-v1:{}", qos_hex::encode(&[7; 32]));
	EphemeralKeys::from_seed(EphemeralSeed::from_file_contents(&seed).unwrap())
		.unwrap()
}

fn export_to_signed_target(
	old_enclave: &Enclave,
	new_enclave: &Enclave,
	envelope: &VersionedManifestEnvelope,
	signer: fn(&Enclave) -> EphemeralKeys,
	domain: EncryptionDomain,
	binding: &[u8; 32],
) -> ProtocolMsg {
	let mut forward = new_enclave.boot_key_forward(envelope);
	// The boot writes the auth seed that `Enclave::auth_key` reads.
	let (_, target) = signer(new_enclave).new_target(domain, binding).unwrap();
	forward.target = Some(base64url::encode(&target.to_cbor()));
	old_enclave.export(envelope, forward)
}

fn quorum_key_ids() -> [(&'static str, AnyKeyId<QuorumKeyId>); 2] {
	[
		(
			"ml-dsa-87",
			AnyKeyId::MlDsa87(ml_dsa_quorum_key(QUORUM_SEED).quorum_key().id()),
		),
		("p256", p256_quorum_key_id(QUORUM_SEED)),
	]
}

/// A v3 envelope approved by one ML-DSA-87 operator, with two ML-DSA-87
/// share-set members and a threshold of two.
fn envelope(
	quorum_key: AnyKeyId<QuorumKeyId>,
	nonce: u32,
	share_post_transport: Transport,
	key_forward_transport: Transport,
) -> VersionedManifestEnvelope {
	let manifest = v3_manifest(
		quorum_key,
		nonce,
		(2..=3)
			.map(|byte| AnyKeyId::MlDsa87(operator(byte).auth_key().id()))
			.collect(),
		share_post_transport,
		key_forward_transport,
	);
	VersionedManifestEnvelope::V3(approve(manifest, QUORUM_SEED))
}

/// What a new enclave's boot key forward response gives the old enclave.
#[derive(Clone)]
struct Forward {
	document: Vec<u8>,
	auth_key: String,
	target: Option<String>,
}

/// A mock enclave behind `qos_host`, waiting for a boot instruction.
struct Enclave {
	host: HostedEnclave,
	clock: MockClock,
}

impl Deref for Enclave {
	type Target = HostedEnclave;

	fn deref(&self) -> &HostedEnclave {
		&self.host
	}
}

impl Enclave {
	async fn start(name: &str) -> Self {
		let nsm = (0..4).fold(MockNsm::new(), |nsm, i| {
			nsm.with_pcr(i, vec![u8::try_from(i).unwrap(); 48])
		});
		let clock = nsm.clock();
		let host = HostedEnclave::start_in_fresh_dir(
			format!("/tmp/key-forward-{name}"),
			nsm,
		)
		.await;
		Self { host, clock }
	}

	/// Boot standard on a manifest with the ML-KEM-1024+P-384 share transport and
	/// `key_forward_transport`, and post the threshold of shares.
	async fn provisioned(
		name: &str,
		quorum_key: AnyKeyId<QuorumKeyId>,
		key_forward_transport: Transport,
	) -> Self {
		let enclave = Self::start(name).await;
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
		&self,
		envelope: &VersionedManifestEnvelope,
	) -> Forward {
		let ProtocolMsg::BootKeyForwardAuthResponse {
			nsm_response: NsmResponse::Attestation { document },
			ephemeral_auth_key,
			target,
		} = self.send(&ProtocolMsg::BootKeyForwardRequest {
			manifest_envelope: Box::new(envelope.clone()),
			pivot: PIVOT.to_vec(),
		})
		else {
			panic!("unexpected boot key forward response");
		};
		Forward { document, auth_key: ephemeral_auth_key, target }
	}

	/// The setup auth key the boot wrote, to sign targets the node never
	/// issued.
	fn auth_key(&self) -> EphemeralKeys {
		EphemeralKeys::from_seed(
			EphemeralSeed::from_file(
				qos_core::handles::ephemeral_auth_seed_path(
					&self.ephemeral_file,
				),
			)
			.unwrap(),
		)
		.unwrap()
	}

	fn export(
		&self,
		envelope: &VersionedManifestEnvelope,
		forward: Forward,
	) -> ProtocolMsg {
		let manifest_envelope = Box::new(envelope.clone());
		let cose_sign1_attestation_doc = forward.document;
		self.send(&match forward.target {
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

	fn inject(&self, exported: ProtocolMsg) -> ProtocolMsg {
		let ProtocolMsg::ExportKeyResponse { encrypted_quorum_key, signature } =
			exported
		else {
			panic!("unexpected export key response {exported:?}");
		};
		self.send(&ProtocolMsg::InjectKeyRequest {
			encrypted_quorum_key,
			signature,
		})
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn ml_kem_key_forward_provisions_the_new_enclave() {
	for (name, quorum_key) in quorum_key_ids() {
		let old_enclave = Enclave::provisioned(
			&format!("original-{name}"),
			quorum_key,
			Transport::MlKem1024P384 {},
		)
		.await;
		let mut renamed = v3_manifest(
			quorum_key,
			2,
			(2..=3)
				.map(|byte| AnyKeyId::MlDsa87(operator(byte).auth_key().id()))
				.collect(),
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
			(
				"same-manifest",
				envelope(
					quorum_key,
					1,
					Transport::MlKem1024P384 {},
					Transport::MlKem1024P384 {},
				),
			),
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
			let new_enclave =
				Enclave::start(&format!("new-{name}-{case}")).await;
			let forward = new_enclave.boot_key_forward(&envelope);
			assert_eq!(
				new_enclave.inject(old_enclave.export(&envelope, forward)),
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
	let old_enclave = Enclave::provisioned(
		&format!("original-retry-{name}"),
		quorum_key,
		Transport::MlKem1024P384 {},
	)
	.await;
	let new_enclave = Enclave::start(&format!("new-retry-{name}")).await;
	let booted = envelope(
		quorum_key,
		1,
		Transport::MlKem1024P384 {},
		Transport::MlKem1024P384 {},
	);
	let lost = new_enclave.boot_key_forward(&booted);
	let retried = new_enclave.boot_key_forward(&booted);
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
		new_enclave.inject(old_enclave.export(&booted, retried)),
		ProtocolMsg::InjectKeyResponse
	);
	assert_eq!(new_enclave.phase(), ProtocolPhase::QuorumKeyProvisioned);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retried_boot_key_forward_returns_no_target_once_it_expires() {
	let [(name, quorum_key), _] = quorum_key_ids();
	let new_enclave = Enclave::start(&format!("new-expired-{name}")).await;
	let booted = envelope(
		quorum_key,
		1,
		Transport::MlKem1024P384 {},
		Transport::MlKem1024P384 {},
	);
	let lost = new_enclave.boot_key_forward(&booted);
	new_enclave.clock.advance(TARGET_LIFETIME_MS - 1);
	assert_eq!(new_enclave.boot_key_forward(&booted).target, lost.target);

	new_enclave.clock.advance(1);
	let retried = new_enclave.boot_key_forward(&booted);
	assert_eq!(retried.auth_key, lost.auth_key);
	assert_eq!(retried.target, None);
	assert_eq!(new_enclave.phase(), ProtocolPhase::WaitingForForwardedKey);
}

#[tokio::test(flavor = "multi_thread")]
async fn key_forward_rejects_invalid_targets_and_envelopes() {
	type Case =
		fn(&Enclave, &Enclave, &VersionedManifestEnvelope) -> ProtocolMsg;
	let cases: [(&str, Case, ProtocolError); 7] = [
		(
			"wrong-attested-id",
			|old_enclave, new_enclave, envelope| {
				let mut forward = new_enclave.boot_key_forward(envelope);
				forward.auth_key =
					base64url::encode(&other_auth_key().auth_key().to_cbor());
				old_enclave.export(envelope, forward)
			},
			ProtocolError::KeyForwardAuthKeyMismatch,
		),
		(
			"bad-target-signature",
			|old_enclave, new_enclave, envelope| {
				export_to_signed_target(
					old_enclave,
					new_enclave,
					envelope,
					|_| other_auth_key(),
					KEY_FORWARD,
					&envelope.manifest_hash(),
				)
			},
			ProtocolError::InvalidKeyForwardTargetSignature,
		),
		(
			"wrong-context",
			|old_enclave, new_enclave, envelope| {
				export_to_signed_target(
					old_enclave,
					new_enclave,
					envelope,
					Enclave::auth_key,
					SHARE_POST,
					&envelope.manifest_hash(),
				)
			},
			ProtocolError::KeyForwardTargetMismatch,
		),
		(
			"wrong-manifest-hash",
			|old_enclave, new_enclave, envelope| {
				export_to_signed_target(
					old_enclave,
					new_enclave,
					envelope,
					Enclave::auth_key,
					KEY_FORWARD,
					&[0; 32],
				)
			},
			ProtocolError::KeyForwardTargetMismatch,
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
				let forward = new_enclave.boot_key_forward(&envelope);
				old_enclave.export(&envelope, forward)
			},
			ProtocolError::KeyForwardTransportMismatch,
		),
		(
			"tampered-envelope",
			|old_enclave, new_enclave, envelope| {
				let forward = new_enclave.boot_key_forward(envelope);
				let ProtocolMsg::ExportKeyResponse {
					mut encrypted_quorum_key,
					signature,
				} = old_enclave.export(envelope, forward)
				else {
					panic!("unexpected export key response");
				};
				let last = encrypted_quorum_key.len() - 3;
				encrypted_quorum_key[last] ^= 1;
				new_enclave.inject(ProtocolMsg::ExportKeyResponse {
					encrypted_quorum_key,
					signature,
				})
			},
			ProtocolError::InvalidEncryptedQuorumKeySignature,
		),
		(
			"reused-target",
			|old_enclave, new_enclave, envelope| {
				let forward = new_enclave.boot_key_forward(envelope);
				let second = forward.clone();
				let first = old_enclave.export(envelope, forward);
				let second = old_enclave.export(envelope, second);
				assert_eq!(
					new_enclave.inject(first),
					ProtocolMsg::InjectKeyResponse
				);
				std::fs::remove_file(&new_enclave.quorum_file).unwrap();
				new_enclave.inject(second)
			},
			ProtocolError::NoMatchingRoute(ProtocolPhase::QuorumKeyProvisioned),
		),
	];

	let (_, quorum_key) = quorum_key_ids()[0];
	let old_enclave = Enclave::provisioned(
		"refused-original",
		quorum_key,
		Transport::MlKem1024P384 {},
	)
	.await;
	let envelope = envelope(
		quorum_key,
		1,
		Transport::MlKem1024P384 {},
		Transport::MlKem1024P384 {},
	);
	for (name, case, error) in cases {
		let new_enclave = Enclave::start(&format!("refused-{name}")).await;
		assert_eq!(
			case(&old_enclave, &new_enclave, &envelope),
			ProtocolMsg::ProtocolErrorResponse(error),
			"{name}"
		);
		assert!(!new_enclave.quorum_file.exists(), "{name}");
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn a_p256_quorum_key_forward_is_verified_before_the_quorum_key_is_written()
 {
	type Tamper = fn(&mut Vec<u8>, &mut Vec<u8>);
	let cases: [(&str, Tamper, ProtocolError); 2] = [
		(
			"tampered-envelope",
			|encrypted_quorum_key, _| {
				let last = encrypted_quorum_key.len() - 3;
				encrypted_quorum_key[last] ^= 1;
			},
			ProtocolError::InvalidEncryptedQuorumKeySignature,
		),
		(
			"other-p256-key",
			|encrypted_quorum_key, signature| {
				let other = qos_p256::P256Pair::generate().unwrap();
				*signature = other.sign(encrypted_quorum_key).unwrap();
			},
			ProtocolError::InvalidEncryptedQuorumKeySignature,
		),
	];

	let quorum_key = p256_quorum_key_id(QUORUM_SEED);
	for ((name, tamper, error), (transport_name, transport)) in
		cases.into_iter().flat_map(|case| {
			[
				("ml-kem", Transport::MlKem1024P384 {}),
				("p256", Transport::P256 {}),
			]
			.map(|transport| (case.clone(), transport))
		}) {
		let name = format!("{name}-{transport_name}");
		let old_enclave = Enclave::provisioned(
			&format!("p256-verify-original-{name}"),
			quorum_key,
			transport,
		)
		.await;
		let envelope =
			envelope(quorum_key, 1, Transport::MlKem1024P384 {}, transport);
		let new_enclave = Enclave::start(&format!("p256-verify-{name}")).await;
		let forward = new_enclave.boot_key_forward(&envelope);
		let ProtocolMsg::ExportKeyResponse {
			mut encrypted_quorum_key,
			mut signature,
		} = old_enclave.export(&envelope, forward)
		else {
			panic!("unexpected export key response");
		};
		tamper(&mut encrypted_quorum_key, &mut signature);
		assert_eq!(
			new_enclave.inject(ProtocolMsg::ExportKeyResponse {
				encrypted_quorum_key,
				signature,
			}),
			ProtocolMsg::ProtocolErrorResponse(error),
			"{name}"
		);
		assert!(!new_enclave.quorum_file.exists(), "{name}");
		assert_eq!(
			new_enclave.phase(),
			ProtocolPhase::UnrecoverableError,
			"{name}"
		);
	}
}

/// Answer one request on a local port with `response`, as a host would, and
/// return the port.
fn answer_once(response: ProtocolMsg) -> String {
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
	port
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
	let envelope = envelope(
		p256_quorum_key_id(QUORUM_SEED),
		1,
		Transport::MlKem1024P384 {},
		Transport::MlKem1024P384 {},
	);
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
		let port = answer_once(response);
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
