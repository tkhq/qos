//! Provisioning of a v3 manifest whose `share_post_transport` is
//! `hpkeMlKem1024EphMlDsa87`: each share holder fetches a one-time
//! target through `qos_host` and posts their share to it, signed by their
//! share-set key.

use std::ops::Deref;

use integration::hosted_enclave::{
	EncryptedShare, HostedEnclave, ShareHolder, approve, ml_dsa_quorum_key,
	operator, p256_quorum_key_id, v3_manifest,
};
use qos_core::protocol::{
	ProtocolError, ProtocolPhase,
	msg::ProtocolMsg,
	services::boot::{
		ManifestEnvelopeV3, RestartPolicy, Transport, VersionedManifestEnvelope,
	},
};
use qos_key_set::{base64url, legacy::AnyKeyId, role::Quorum};
use qos_nsm::{
	mock::{MockClock, MockNsm},
	types::NsmResponse,
};
use zeroize::Zeroizing;

const QUORUM_SEED: [u8; 32] = [9; 32];
const PIVOT: &[u8] = b"share post pivot";
const TARGET_LIFETIME_MS: u64 = 3 * 60 * 60 * 1000;
const MAX_OPEN_TARGETS: u8 = 32;

/// A legacy P-256 share holder and two ML-DSA-87 share holders.
fn holders() -> Vec<ShareHolder> {
	vec![
		ShareHolder::P256(qos_p256::P256Pair::generate().unwrap()),
		ShareHolder::MlDsa87(operator(2)),
		ShareHolder::MlDsa87(operator(3)),
	]
}

/// A v3 envelope approved by one ML-DSA-87 operator, whose share set is
/// `holders` with a threshold of two.
fn envelope(
	quorum_key: AnyKeyId<Quorum>,
	holders: &[ShareHolder],
) -> ManifestEnvelopeV3 {
	let manifest = v3_manifest(
		quorum_key,
		1,
		PIVOT,
		RestartPolicy::Never,
		holders.iter().map(ShareHolder::id).collect(),
		Transport::MlKem1024 {},
		Transport::MlKem1024 {},
	);
	approve(manifest, QUORUM_SEED)
}

fn ml_dsa_quorum_key_id() -> AnyKeyId<Quorum> {
	AnyKeyId::MlDsa87(ml_dsa_quorum_key(QUORUM_SEED).quorum_key().id())
}

/// A mock enclave behind `qos_host`, booted with a v3 manifest.
struct Enclave {
	host: HostedEnclave,
	holders: Vec<ShareHolder>,
	manifest_hash: [u8; 32],
	clock: MockClock,
}

impl Deref for Enclave {
	type Target = HostedEnclave;

	fn deref(&self) -> &HostedEnclave {
		&self.host
	}
}

impl Enclave {
	async fn boot(name: &str, quorum_key: AnyKeyId<Quorum>) -> Self {
		Self::boot_with(name, quorum_key, holders()).await
	}

	async fn boot_with(
		name: &str,
		quorum_key: AnyKeyId<Quorum>,
		holders: Vec<ShareHolder>,
	) -> Self {
		let nsm = MockNsm::new();
		let clock = nsm.clock();
		let host = HostedEnclave::start_in_fresh_dir(
			format!("/tmp/share-post-{name}"),
			nsm,
		)
		.await;

		let envelope = envelope(quorum_key, &holders);
		let enclave = Self {
			host,
			holders,
			manifest_hash: envelope.manifest.manifest_hash(),
			clock,
		};
		let response = enclave.send(&ProtocolMsg::BootStandardRequest {
			manifest_envelope: Box::new(VersionedManifestEnvelope::V3(
				envelope,
			)),
			pivot: PIVOT.to_vec(),
		});
		assert!(
			matches!(response, ProtocolMsg::BootStandardAuthResponse { .. }),
			"{response:?}"
		);
		enclave
	}

	fn member(&self, holder: usize) -> String {
		self.holders[holder].id().to_string()
	}

	/// The share target response for the share-set member `holder`.
	fn target_of(&self, holder: usize) -> ProtocolMsg {
		self.send(&ProtocolMsg::ShareTargetRequest {
			member: self.member(holder),
		})
	}

	/// Fetch the share-set member's target and make the sender checks
	/// against the attestation document and auth key beside it.
	fn encrypt_to_target_of(
		&self,
		holder: usize,
		share: &[u8],
	) -> EncryptedShare {
		self.encrypt_share_to_target(
			self.member(holder),
			&self.manifest_hash,
			share,
		)
	}

	/// Post `encrypted` as `holder`, signed by `holder`.
	fn post(&self, holder: usize, encrypted: &EncryptedShare) -> ProtocolMsg {
		self.send(&self.holders[holder].post(&self.manifest_hash, encrypted))
	}

	fn post_share(&self, holder: usize, share: &[u8]) -> ProtocolMsg {
		self.host.post_share(&self.holders[holder], &self.manifest_hash, share)
	}
}

fn shares(seed: [u8; 32]) -> Vec<Zeroizing<Vec<u8>>> {
	qos_crypto::shamir::shares_generate(&seed, 3, 2).unwrap()
}

fn target(response: ProtocolMsg) -> String {
	let ProtocolMsg::ShareTargetResponse {
		nsm_response: NsmResponse::Attestation { .. },
		target,
		..
	} = response
	else {
		panic!("unexpected share target response: {response:?}");
	};
	target
}

#[tokio::test(flavor = "multi_thread")]
async fn ml_kem_share_posts_provision_the_quorum_key_at_the_threshold() {
	for (name, quorum_key) in [
		("ml-dsa-87", ml_dsa_quorum_key_id()),
		("p256", p256_quorum_key_id(QUORUM_SEED)),
	] {
		let enclave = Enclave::boot(name, quorum_key).await;
		let shares = shares(QUORUM_SEED);

		assert_eq!(
			enclave.post_share(0, &shares[0]),
			ProtocolMsg::ProvisionResponse { reconstructed: false },
			"{name}"
		);
		assert_eq!(enclave.phase(), ProtocolPhase::WaitingForQuorumShards);
		assert!(!enclave.quorum_file.exists());
		assert_eq!(
			enclave.target_of(0),
			ProtocolMsg::ProtocolErrorResponse(ProtocolError::SharePosted),
			"{name}"
		);

		assert_eq!(
			enclave.post_share(1, &shares[1]),
			ProtocolMsg::ProvisionResponse { reconstructed: true },
			"{name}"
		);
		assert_eq!(enclave.phase(), ProtocolPhase::QuorumKeyProvisioned);
		assert_eq!(
			std::fs::read_to_string(&*enclave.quorum_file).unwrap(),
			qos_hex::encode(&QUORUM_SEED),
			"{name}"
		);
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn ml_kem_share_posts_are_refused() {
	type Case = fn(&Enclave) -> ProtocolMsg;
	let cases: [(&str, Case, ProtocolError); 7] = [
		(
			"unknown-member",
			|enclave| {
				enclave.send(&ProtocolMsg::SharePostAuthRequest {
					member: "nobody".to_string(),
					envelope: "{}".to_string(),
					member_key: String::new(),
					signature: String::new(),
				})
			},
			ProtocolError::NotShareSetMember,
		),
		(
			"unsigned",
			|enclave| {
				let shares = shares(QUORUM_SEED);
				let encrypted = enclave.encrypt_to_target_of(1, &shares[1]);
				enclave.send(&ProtocolMsg::SharePostRequest {
					member: enclave.member(1),
					envelope: encrypted.envelope,
				})
			},
			ProtocolError::ShareHolderUnauthenticated,
		),
		(
			"wrong-target",
			|enclave| {
				let shares = shares(QUORUM_SEED);
				let encrypted = enclave.encrypt_to_target_of(1, &shares[1]);
				let other = enclave.encrypt_to_target_of(2, &shares[2]);
				enclave.post(
					2,
					&EncryptedShare {
						target: other.target,
						envelope: encrypted.envelope,
					},
				)
			},
			ProtocolError::DecryptionFailed,
		),
		(
			"reused-target",
			|enclave| {
				let shares = shares(QUORUM_SEED);
				let encrypted = enclave.encrypt_to_target_of(1, &shares[1]);
				enclave.post(1, &encrypted);
				enclave.post(1, &encrypted)
			},
			ProtocolError::NoShareTarget,
		),
		(
			"wrong-share",
			|enclave| {
				let mut shares = shares(QUORUM_SEED);
				*shares[1].last_mut().unwrap() ^= 1;
				enclave.post_share(0, &shares[0]);
				enclave.post_share(1, &shares[1])
			},
			ProtocolError::ReconstructionErrorIncorrectPubKey,
		),
		(
			"other-quorum-key",
			|enclave| {
				let shares = shares([8; 32]);
				enclave.post_share(0, &shares[0]);
				enclave.post_share(1, &shares[1])
			},
			ProtocolError::ReconstructionErrorIncorrectPubKey,
		),
		(
			"p256-transport",
			|enclave| {
				enclave.send(&ProtocolMsg::ProvisionRequest {
					share: vec![1; 32],
					approval: qos_core::protocol::services::boot::Approval {
						member:
							qos_core::protocol::services::boot::QuorumMember {
								alias: "holder0".to_string(),
								pub_key: vec![],
							},
						signature: vec![],
					},
				})
			},
			ProtocolError::ShareTransportNotP256,
		),
	];

	for (name, case, error) in cases {
		let enclave = Enclave::boot(name, ml_dsa_quorum_key_id()).await;
		assert_eq!(
			case(&enclave),
			ProtocolMsg::ProtocolErrorResponse(error),
			"{name}"
		);
		assert_eq!(
			enclave.phase(),
			ProtocolPhase::UnrecoverableError,
			"{name}"
		);
		assert!(!enclave.quorum_file.exists(), "{name}");
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_share_posts_are_refused() {
	for (name, holder) in [("p256-holder", 0), ("ml-dsa-87-holder", 1)] {
		for forgery in 0..4 {
			let name = format!("forged-{name}-{forgery}");
			let enclave = Enclave::boot(&name, ml_dsa_quorum_key_id()).await;
			let shares = shares(QUORUM_SEED);
			let encrypted =
				enclave.encrypt_to_target_of(holder, &shares[holder]);
			let ProtocolMsg::SharePostAuthRequest {
				member,
				envelope,
				member_key,
				signature,
			} = enclave.holders[holder].post(&enclave.manifest_hash, &encrypted)
			else {
				panic!("unexpected share post request");
			};
			let (other_key, other_signature) = enclave.holders[2].sign("other");
			let (member_key, signature) = match forgery {
				0 => (other_key, signature),
				1 => (member_key, other_signature),
				2 => (member_key, String::new()),
				_ => {
					let ProtocolMsg::SharePostAuthRequest {
						signature: other_post,
						..
					} = enclave.holders[holder].post(
						&enclave.manifest_hash,
						&enclave.encrypt_to_target_of(holder, &shares[2]),
					)
					else {
						panic!("unexpected share post request");
					};
					(member_key, other_post)
				}
			};
			assert_eq!(
				enclave.send(&ProtocolMsg::SharePostAuthRequest {
					member,
					envelope,
					member_key,
					signature,
				}),
				ProtocolMsg::ProtocolErrorResponse(
					ProtocolError::ShareHolderUnauthenticated
				),
				"{name}"
			);
			assert_eq!(
				enclave.phase(),
				ProtocolPhase::UnrecoverableError,
				"{name}"
			);
			assert!(!enclave.quorum_file.exists(), "{name}");
		}
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_target_is_replaced_and_a_post_to_it_is_refused() {
	let enclave = Enclave::boot("expiry", ml_dsa_quorum_key_id()).await;
	let shares = shares(QUORUM_SEED);
	let first = target(enclave.target_of(1));
	let unused = target(enclave.target_of(2));

	enclave.clock.advance(TARGET_LIFETIME_MS - 1);
	assert_eq!(target(enclave.target_of(1)), first);
	assert_eq!(target(enclave.target_of(2)), unused);
	let encrypted = enclave.encrypt_to_target_of(1, &shares[1]);
	assert_eq!(base64url::encode(&encrypted.target.to_cbor()), first);

	enclave.clock.advance(1);
	assert_ne!(target(enclave.target_of(2)), unused);
	assert_eq!(
		enclave.post(1, &encrypted),
		ProtocolMsg::ProtocolErrorResponse(ProtocolError::NoShareTarget)
	);
	assert_eq!(enclave.phase(), ProtocolPhase::UnrecoverableError);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_target_past_the_bound_evicts_the_oldest_open_target() {
	let mut holders = holders();
	holders.extend(
		(2..MAX_OPEN_TARGETS).map(|_| {
			ShareHolder::P256(qos_p256::P256Pair::generate().unwrap())
		}),
	);
	let enclave =
		Enclave::boot_with("eviction", ml_dsa_quorum_key_id(), holders).await;
	let shares = shares(QUORUM_SEED);
	let oldest = enclave.encrypt_to_target_of(0, &shares[0]);
	let second = target(enclave.target_of(1));
	for holder in 2..usize::from(MAX_OPEN_TARGETS) {
		target(enclave.target_of(holder));
	}

	target(enclave.target_of(usize::from(MAX_OPEN_TARGETS)));
	assert_eq!(target(enclave.target_of(1)), second);
	assert_eq!(
		enclave.post(0, &oldest),
		ProtocolMsg::ProtocolErrorResponse(ProtocolError::NoShareTarget)
	);
	assert_eq!(enclave.phase(), ProtocolPhase::UnrecoverableError);
}
