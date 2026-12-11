//! A mock enclave served behind `qos_host` for tests that speak to it over HTTP.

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
			ApprovalV3, EphemeralKinds, KeyTableEntry, ManifestEnvelopeV3,
			ManifestSetMemberV3, ManifestSetV3, ManifestV3, ManifestVersionV3,
			NamespaceV3, NitroConfig, PivotConfigV3, RestartPolicy,
			ShareSetMemberV3, ShareSetV3, Transport,
		},
		services::provision::share_post_auth_record,
	},
	reaper::Reaper,
};
use qos_host::host::HostServer;
use qos_key_set::{
	OperatorKeys, QuorumKeys, SignedTarget, base64url,
	context::{MANIFEST_APPROVAL, SHARE_APPROVAL, SHARE_POST},
	encrypt_to_attested_target,
	legacy::{AnyKeyId, P256Public},
	role::{Operator, Quorum},
	seed::{OperatorSeed, QuorumSeed},
};
use qos_nsm::{
	mock::MockNsm, nitro::unsafe_attestation_doc_from_der, types::NsmResponse,
};
use qos_test_primitives::PathWrapper;
use zeroize::Zeroizing;

use crate::{wait_for_tcp_sock, wait_for_usock};

/// A pivot the reaper can spawn on Linux and macOS, and that exits at once.
/// A pivot that fails to spawn shuts the enclave down, and the manifests
/// built here restart it always, so a provisioned enclave keeps serving.
pub const PIVOT: &[u8] = b"#!/bin/sh\n";

/// Remove `path` if it exists and create it as an empty directory that is
/// removed again on drop.
///
/// # Panics
/// Panics if the directory cannot be created.
#[must_use]
pub fn fresh_dir(path: String) -> PathWrapper<String> {
	let dir = PathWrapper::from(path);
	drop(std::fs::remove_dir_all(&*dir));
	std::fs::create_dir_all(&*dir).unwrap();
	dir
}

/// The ML-DSA-87 operator keys derived from a seed of 32 `byte`s.
///
/// # Panics
/// Never, the seed is always well formed.
#[must_use]
pub fn operator(byte: u8) -> OperatorKeys {
	let seed = format!("op-seed-v1:{}", qos_hex::encode(&[byte; 32]));
	OperatorKeys::from_seed(OperatorSeed::from_file_contents(&seed).unwrap())
		.unwrap()
}

/// The ML-DSA-87 quorum keys derived from `seed`.
///
/// # Panics
/// Never, the seed is always well formed.
#[must_use]
pub fn ml_dsa_quorum_key(seed: [u8; 32]) -> QuorumKeys {
	QuorumKeys::from_seed(
		QuorumSeed::from_file_contents(&qos_hex::encode(&seed)).unwrap(),
	)
	.unwrap()
}

/// The id of the P-256 quorum key derived from `seed`.
///
/// # Panics
/// Never, the seed is always well formed.
#[must_use]
pub fn p256_quorum_key_id(seed: [u8; 32]) -> AnyKeyId<Quorum> {
	let pair =
		qos_p256::P256Pair::from_master_seed(&Zeroizing::new(seed)).unwrap();
	AnyKeyId::P256(P256Public::from(pair.public_key()).id())
}

/// The manifest set member backed by `operator(1)`.
fn approver() -> ManifestSetMemberV3 {
	ManifestSetMemberV3 {
		alias: "approver".to_string(),
		key_id: operator(1).auth_key().id(),
	}
}

/// A Nitro config with placeholder PCRs and root certificate.
fn nitro_config() -> NitroConfig {
	NitroConfig {
		pcr0: vec![0; 48],
		pcr1: vec![1; 48],
		pcr2: vec![2; 48],
		pcr3: vec![3; 48],
		aws_root_certificate: vec![4; 8],
		qos_commit: "commit".to_string(),
	}
}

/// A v3 manifest in namespace `pq` running [`PIVOT`], approved by
/// `approver` alone, whose share set holds `share_set` as `holder0..` with a
/// threshold of two.
#[must_use]
pub fn v3_manifest(
	quorum_key: AnyKeyId<Quorum>,
	nonce: u32,
	share_set: Vec<AnyKeyId<Operator>>,
	share_post_transport: Transport,
	key_forward_transport: Transport,
) -> ManifestV3 {
	ManifestV3 {
		version: ManifestVersionV3::V3,
		namespace: NamespaceV3 { name: "pq".to_string(), nonce, quorum_key },
		pivot: PivotConfigV3 {
			hash: qos_crypto::sha_256(PIVOT),
			restart: RestartPolicy::Always,
			bridge_config: vec![],
			debug_mode: false,
			args: vec![],
			env: None,
		},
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
		enclave: nitro_config(),
		dns: None,
	}
}

/// Wrap `manifest` in an envelope approved by `approver`, with a key table
/// holding `operator(1..=3)` and the quorum key derived from `quorum_seed`:
/// a COSE key for an ML-DSA-87 quorum key, or a `p256LegacyKey` entry for a
/// P-256 quorum key.
///
/// # Panics
/// Panics if the manifest's ML-DSA-87 quorum key is not derived from
/// `quorum_seed`.
#[must_use]
pub fn approve(
	manifest: ManifestV3,
	quorum_seed: [u8; 32],
) -> ManifestEnvelopeV3 {
	let mut table: Vec<(String, String)> = (1..=3)
		.map(operator)
		.map(|o| {
			(o.auth_key().id().to_string(), o.auth_key().key_table_entry())
		})
		.collect();
	match manifest.namespace.quorum_key {
		AnyKeyId::MlDsa87(id) => {
			let key = ml_dsa_quorum_key(quorum_seed);
			assert_eq!(key.quorum_key().id(), id);
			table.push((id.to_string(), key.quorum_key().key_table_entry()));
		}
		AnyKeyId::P256(id) => {
			let pair = qos_p256::P256Pair::from_master_seed(&Zeroizing::new(
				quorum_seed,
			))
			.unwrap();
			let entry = KeyTableEntry::P256LegacyKey {
				id: *qos_key_set::TypedKeyId::key_id(&id),
				key: pair.public_key().to_bytes(),
			};
			table
				.push((id.to_string(), serde_json::to_string(&entry).unwrap()));
		}
	}
	table.sort();

	let signature =
		operator(1).sign(MANIFEST_APPROVAL, &manifest.manifest_hash()).unwrap();
	ManifestEnvelopeV3 {
		key_table: table
			.iter()
			.map(|(_, entry)| serde_json::from_str(entry).unwrap())
			.collect(),
		manifest_set_approvals: vec![ApprovalV3 {
			member: approver(),
			signature,
		}],
		manifest,
		share_set_approvals: vec![],
	}
}

/// A mock enclave run by the reaper in `dir`, with a `qos_host` in front of
/// it on a free local port.
pub struct HostedEnclave {
	/// The port `qos_host` listens on.
	pub port: u16,
	/// The enclave's quorum key file.
	pub quorum_file: PathBuf,
	/// The enclave's ephemeral key file.
	pub ephemeral_file: PathBuf,
	url: String,
	_dir: Option<PathWrapper<String>>,
}

impl HostedEnclave {
	/// Start the reaper with `nsm` and `qos_host`, and wait until both
	/// accept connections.
	///
	/// # Panics
	/// Panics if no free port is found or a socket never comes up.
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
			url: format!("http://127.0.0.1:{port}/qos/message"),
			_dir: None,
		}
	}

	/// [`Self::start`] in [`fresh_dir`]`(path)`, which is removed when the
	/// enclave is dropped.
	///
	/// # Panics
	/// Panics if the directory cannot be created or the enclave does not
	/// start.
	pub async fn start_in_fresh_dir(path: String, nsm: MockNsm) -> Self {
		let dir = fresh_dir(path);
		let host = Self::start(&dir, nsm).await;
		Self { _dir: Some(dir), ..host }
	}

	/// Send `msg` through `qos_host` and return the enclave's response.
	///
	/// # Panics
	/// Panics if the request fails or the response does not decode.
	pub fn send(&self, msg: &ProtocolMsg) -> ProtocolMsg {
		let response = ureq::post(&self.url)
			.send_bytes(&msg.to_json_wire().unwrap())
			.unwrap();
		let mut buf = Vec::new();
		response.into_reader().read_to_end(&mut buf).unwrap();
		ProtocolMsg::from_wire_any(&buf).unwrap()
	}

	/// The enclave's current phase.
	///
	/// # Panics
	/// Panics if the enclave does not answer with a status response.
	#[must_use]
	pub fn phase(&self) -> ProtocolPhase {
		let ProtocolMsg::StatusResponse(phase) =
			self.send(&ProtocolMsg::StatusRequest)
		else {
			panic!("unexpected status response");
		};
		phase
	}

	/// Fetch `member`'s share target, make the sender checks against the
	/// attestation document and auth key beside it, and encrypt `share` to
	/// it.
	///
	/// # Panics
	/// Panics if the enclave does not return an attested target or the
	/// sender checks fail.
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
		let public_key = document.public_key.unwrap();
		let envelope = encrypt_to_attested_target(
			EphemeralKinds { auth: true }.split_public_key(&public_key).1,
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

	/// Encrypt `share` to `holder`'s target and post it signed by
	/// `holder`.
	///
	/// # Panics
	/// Panics if the enclave does not return an attested target or the
	/// sender checks fail.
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
		self.send(&holder.post(manifest_hash, &encrypted))
	}
}

/// A share encrypted to a member's one-time target, with the target.
pub struct EncryptedShare {
	/// The target the share is encrypted to.
	pub target: SignedTarget,
	/// The share's encryption envelope as base64url CBOR.
	pub envelope: String,
}

/// The signing key of a share-set member.
pub enum ShareHolder {
	/// A legacy P-256 member.
	P256(qos_p256::P256Pair),
	/// An ML-DSA-87 member.
	MlDsa87(OperatorKeys),
}

impl ShareHolder {
	/// The member's key id.
	///
	/// # Panics
	/// Never, a P-256 pair's public key is always well formed.
	#[must_use]
	pub fn id(&self) -> AnyKeyId<Operator> {
		match self {
			Self::P256(pair) => AnyKeyId::P256(
				P256Public::from_bytes(&pair.public_key().to_bytes())
					.unwrap()
					.id(),
			),
			Self::MlDsa87(keys) => AnyKeyId::MlDsa87(keys.auth_key().id()),
		}
	}

	/// The member's public key and signature over `record`.
	///
	/// # Panics
	/// Panics if signing fails.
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

	/// The member's signed post of `encrypted`.
	#[must_use]
	pub fn post(
		&self,
		manifest_hash: &[u8; 32],
		encrypted: &EncryptedShare,
	) -> ProtocolMsg {
		let (member_key, signature) = self.sign(&share_post_auth_record(
			manifest_hash,
			&encrypted.target,
			&encrypted.envelope,
		));
		ProtocolMsg::SharePostAuthRequest {
			member: self.id().to_string(),
			envelope: encrypted.envelope.clone(),
			member_key,
			signature,
		}
	}
}
