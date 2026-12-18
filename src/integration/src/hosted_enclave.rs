//! A mock enclave behind `qos_host` for HTTP tests.

use std::{
	io::Read,
	net::{Ipv4Addr, SocketAddr},
	path::{Path, PathBuf},
	time::Duration,
};

use qos_core::{
	handles::Handles,
	io::SocketAddress,
	protocol::{
		ProtocolPhase,
		msg::ProtocolMsg,
		services::boot::{
			AnyKeyId, ApprovalV3, EnclaveMode, EnclaveV3, EphemeralKinds,
			KeyTableEntry, ManifestEnvelopeV3, ManifestSetMemberV3,
			ManifestSetV3, ManifestV3, ManifestVersionV3, NamespaceV3,
			NitroConfig, PivotConfigV3, RestartPolicy, ShareSetMemberV3,
			ShareSetV3, Transport, WorkloadName, WorkloadsV3,
			encrypt_to_attested_target,
		},
		services::provision::share_post_auth_record,
	},
	reaper::Reaper,
};
use qos_hex::base64url;
use qos_host::host::HostServer;
use qos_key_set::{
	OperatorKeyId, OperatorKeys, QuorumKeyId, SignedTarget, TypedKeyId,
	VerifyingKey,
	domain::{MANIFEST_APPROVAL, SHARE_APPROVAL, SHARE_POST},
	legacy::P256KeyId,
	seed::{OperatorSeed, QuorumSeed},
};
use qos_nsm::{
	mock::{MockClock, MockNsm},
	nitro::unsafe_attestation_doc_from_der,
	types::NsmResponse,
};
use qos_p256::P256Pair;
use qos_test_primitives::PathWrapper;
use zeroize::Zeroizing;

use crate::{wait_for_tcp_sock, wait_for_usock};

pub use qos_core::protocol::services::provision::{
	MAX_OPEN_TARGETS, TARGET_LIFETIME_MS,
};

/// A pivot that exits at once; the manifests here restart it.
pub const PIVOT: &[u8] = b"#!/bin/sh\n";

/// An empty directory at `path`, removed on drop.
#[must_use]
pub fn fresh_dir(path: String) -> PathWrapper<String> {
	let dir = PathWrapper::from(path);
	drop(std::fs::remove_dir_all(&*dir));
	std::fs::create_dir_all(&*dir).unwrap();
	dir
}

/// ML-DSA-87 operator keys from a seed of 32 `byte`s.
#[must_use]
pub fn operator(byte: u8) -> OperatorKeys {
	let seed = format!("op-seed-v1:{}", qos_hex::encode(&[byte; 32]));
	OperatorKeys::from_seed(OperatorSeed::from_file_contents(&seed).unwrap())
		.unwrap()
}

fn ml_dsa_quorum_key(seed: [u8; 32]) -> VerifyingKey<QuorumKeyId> {
	QuorumSeed::from_file_contents(&qos_hex::encode(&seed))
		.and_then(QuorumSeed::verifying_key)
		.unwrap()
}

/// The ML-DSA-87 quorum key id from `seed`.
#[must_use]
pub fn ml_dsa_quorum_key_id(seed: [u8; 32]) -> AnyKeyId<QuorumKeyId> {
	AnyKeyId::MlDsa87(ml_dsa_quorum_key(seed).id())
}

/// The P-256 quorum key id from `seed`.
#[must_use]
pub fn p256_quorum_key_id(seed: [u8; 32]) -> AnyKeyId<QuorumKeyId> {
	let pair = P256Pair::from_master_seed(&Zeroizing::new(seed)).unwrap();
	AnyKeyId::P256(P256KeyId::from_public_key(&pair.public_key()))
}

fn approver() -> ManifestSetMemberV3 {
	ManifestSetMemberV3 {
		alias: "approver".to_string(),
		key_id: operator(1).auth_key().id(),
	}
}

/// A v3 manifest running [`PIVOT`] with `share_set` at threshold two.
#[must_use]
pub fn v3_manifest(
	quorum_key: AnyKeyId<QuorumKeyId>,
	nonce: u32,
	share_set: Vec<AnyKeyId<OperatorKeyId>>,
	share_post_transport: Transport,
	key_forward_transport: Transport,
) -> ManifestV3 {
	ManifestV3 {
		version: ManifestVersionV3::V3,
		namespace: NamespaceV3 { name: "pq".to_string(), nonce, quorum_key },
		workloads: WorkloadsV3::single_pivot(
			WorkloadName::pivot(),
			PivotConfigV3 {
				hash: qos_crypto::sha_256(PIVOT),
				restart: RestartPolicy::Always,
				args: vec![],
				env: None,
			},
		),
		bridge_config: vec![],
		manifest_set: ManifestSetV3 { threshold: 1, members: vec![approver()] },
		share_set: ShareSetV3 {
			threshold: 2,
			members: share_set
				.into_iter()
				.enumerate()
				.map(|(i, key_id)| ShareSetMemberV3 {
					alias: format!("holder{i}"),
					key_id,
				})
				.collect(),
		},
		share_post_transport,
		key_forward_transport,
		enclave: EnclaveV3::new(
			EnclaveMode::Attested,
			NitroConfig {
				pcr0: vec![0; 48],
				pcr1: vec![1; 48],
				pcr2: vec![2; 48],
				pcr3: vec![3; 48],
				aws_root_certificate: vec![4; 8],
				qos_commit: "commit".to_string(),
			},
		)
		.unwrap(),
		dns: None,
	}
}

/// `manifest` approved by `approver`, with its key table.
#[must_use]
pub fn approve(
	manifest: ManifestV3,
	quorum_seed: [u8; 32],
) -> ManifestEnvelopeV3 {
	let mut key_table: Vec<_> = (1..=3)
		.map(operator)
		.map(|operator| KeyTableEntry::from(operator.auth_key()))
		.collect();
	key_table.push(match manifest.namespace.quorum_key {
		AnyKeyId::MlDsa87(id) => {
			let key = ml_dsa_quorum_key(quorum_seed);
			assert_eq!(key.id(), id);
			KeyTableEntry::from(&key)
		}
		AnyKeyId::P256(id) => {
			let pair = P256Pair::from_master_seed(&Zeroizing::new(quorum_seed))
				.unwrap();
			KeyTableEntry::P256LegacyKey {
				id: *id.key_id(),
				key: pair.public_key().to_bytes(),
			}
		}
	});
	key_table.sort_by_key(|entry| base64url::encode(entry.id().digest()));

	let signature =
		operator(1).sign(MANIFEST_APPROVAL, &manifest.manifest_hash()).unwrap();
	ManifestEnvelopeV3 {
		key_table,
		manifest_set_approvals: vec![ApprovalV3 {
			member: approver(),
			signature,
		}],
		manifest,
		share_set_approvals: vec![],
	}
}

/// A reaper-run mock enclave behind `qos_host` on a free local port.
pub struct HostedEnclave {
	pub port: u16,
	pub quorum_file: PathBuf,
	pub ephemeral_file: PathBuf,
	pub clock: MockClock,
	url: String,
	_dir: Option<PathWrapper<String>>,
}

impl HostedEnclave {
	/// Start the reaper and `qos_host` and wait until both accept connections.
	pub async fn start(dir: &Path, nsm: MockNsm) -> Self {
		let socket = dir.join("enclave.sock");
		let quorum_file = dir.join("quorum.key");
		let ephemeral_file = dir.join("ephemeral.key");
		let handles = Handles::new(
			ephemeral_file.display().to_string(),
			quorum_file.display().to_string(),
			dir.join("enclave-manifest").display().to_string(),
			dir.join("enclave-pivot").display().to_string(),
		);
		let enclave_socket = SocketAddress::new_unix(&socket);
		let clock = nsm.clock();
		tokio::spawn(async move {
			Reaper::execute(&handles, Box::new(nsm), enclave_socket, None)
				.await
				.unwrap();
		});
		let port = qos_test_primitives::find_free_port().unwrap();
		let host = HostServer::new(
			SocketAddress::new_unix(&socket),
			Duration::from_secs(5),
			SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
			None,
		);
		tokio::spawn(host.serve());
		wait_for_usock(&socket).await;
		wait_for_tcp_sock(&(Ipv4Addr::LOCALHOST, port)).await;
		Self {
			port,
			quorum_file,
			ephemeral_file,
			clock,
			url: format!("http://127.0.0.1:{port}/qos/message"),
			_dir: None,
		}
	}

	/// [`Self::start`] in [`fresh_dir`]`(path)`.
	pub async fn start_in_fresh_dir(path: String, nsm: MockNsm) -> Self {
		let dir = fresh_dir(path);
		let host = Self::start(&dir, nsm).await;
		Self { _dir: Some(dir), ..host }
	}

	/// Send `msg` through `qos_host`.
	pub fn send(&self, msg: &ProtocolMsg) -> ProtocolMsg {
		let response = ureq::post(&self.url)
			.send_bytes(&msg.to_json_wire().unwrap())
			.unwrap();
		let mut buf = Vec::new();
		response.into_reader().read_to_end(&mut buf).unwrap();
		ProtocolMsg::from_wire_any(&buf).unwrap()
	}

	/// The enclave phase.
	#[must_use]
	pub fn phase(&self) -> ProtocolPhase {
		let ProtocolMsg::StatusResponse(phase) =
			self.send(&ProtocolMsg::StatusRequest)
		else {
			panic!("unexpected status response");
		};
		phase
	}

	/// Fetch `member`'s target, run the sender checks, encrypt `share` to it.
	#[must_use]
	pub fn encrypt_share_to_target(
		&self,
		member: String,
		manifest_hash: &[u8; 32],
		share: &[u8],
	) -> EncryptedShare {
		let ProtocolMsg::ShareTargetResponse {
			nsm_response: NsmResponse::Attestation { document },
			ephemeral_auth_key,
			target,
		} = self.send(&ProtocolMsg::ShareTargetRequest { member })
		else {
			panic!("unexpected share target response");
		};
		let document = unsafe_attestation_doc_from_der(&document).unwrap();
		let target =
			SignedTarget::from_cbor(&base64url::decode(&target).unwrap())
				.unwrap();
		let ProtocolMsg::ManifestEnvelopeResponse { manifest_envelope } =
			self.send(&ProtocolMsg::ManifestEnvelopeRequest)
		else {
			panic!("unexpected manifest envelope response");
		};
		let kinds = EphemeralKinds::of(&manifest_envelope.unwrap());
		let public_key = document.public_key.unwrap();
		let envelope = encrypt_to_attested_target(
			kinds.split_public_key(&public_key).1,
			&document.user_data.unwrap(),
			&base64url::decode(&ephemeral_auth_key).unwrap(),
			&target,
			SHARE_POST,
			manifest_hash,
			share,
		)
		.unwrap();
		let envelope = base64url::encode(&envelope.to_cbor());
		EncryptedShare { target, envelope }
	}

	/// Encrypt `share` to `holder`'s target and post it signed by `holder`.
	pub fn post_share(
		&self,
		holder: &ShareHolder,
		manifest_hash: &[u8; 32],
		share: &[u8],
	) -> ProtocolMsg {
		let encrypted = self.encrypt_share_to_target(
			holder.id().to_string(),
			manifest_hash,
			share,
		);
		self.send(&holder.post(manifest_hash, encrypted))
	}
}

/// A share encrypted to a member's one-time target.
#[derive(Clone)]
pub struct EncryptedShare {
	pub target: SignedTarget,
	/// Base64url CBOR encryption envelope.
	pub envelope: String,
}

/// A share-set member's signing key.
pub enum ShareHolder {
	P256(P256Pair),
	MlDsa87(OperatorKeys),
}

impl ShareHolder {
	#[must_use]
	pub fn id(&self) -> AnyKeyId<OperatorKeyId> {
		match self {
			Self::P256(pair) => {
				AnyKeyId::P256(P256KeyId::from_public_key(&pair.public_key()))
			}
			Self::MlDsa87(keys) => AnyKeyId::MlDsa87(keys.auth_key().id()),
		}
	}

	/// Public key and signature over `record`.
	#[must_use]
	pub fn sign(&self, record: &str) -> (String, String) {
		match self {
			Self::P256(pair) => (
				qos_hex::encode(&pair.public_key().to_bytes()),
				qos_hex::encode(&pair.sign(record.as_bytes()).unwrap()),
			),
			Self::MlDsa87(keys) => (
				base64url::encode(&keys.auth_key().to_cbor()),
				base64url::encode(
					&keys
						.sign(SHARE_APPROVAL, record.as_bytes())
						.unwrap()
						.to_cbor(),
				),
			),
		}
	}

	#[must_use]
	pub fn post(
		&self,
		manifest_hash: &[u8; 32],
		encrypted: EncryptedShare,
	) -> ProtocolMsg {
		let EncryptedShare { target, envelope } = encrypted;
		let (member_key, signature) = self.sign(&share_post_auth_record(
			manifest_hash,
			&target,
			&envelope,
		));
		ProtocolMsg::SharePostAuthRequest {
			member: self.id().to_string(),
			envelope,
			member_key,
			signature,
		}
	}
}
