//! A standard boot rejects a v3 manifest that could never provision or run
//! its pivot before it commits to the manifest.

use integration::hosted_enclave::{
	HostedEnclave, approve, operator, p256_quorum_key_id, v3_manifest,
};
use qos_core::protocol::{
	ProtocolError,
	msg::ProtocolMsg,
	services::boot::{
		BridgeConfig, EnvValue, EnvVar, EnvVars, ManifestV3, RestartPolicy,
		ShareApprovalV3, Transport,
	},
};
use qos_key_set::legacy::AnyKeyId;
use qos_nsm::mock::MockNsm;

const QUORUM_SEED: [u8; 32] = [5; 32];
const PIVOT: &[u8] = b"pivot";

/// A manifest whose share set holds `operator(1..=3)`, so the approval's key
/// table names exactly the manifest's keys.
fn manifest(share_post_transport: Transport) -> ManifestV3 {
	v3_manifest(
		p256_quorum_key_id(QUORUM_SEED),
		1,
		PIVOT,
		RestartPolicy::Never,
		(1..=3)
			.map(|i| AnyKeyId::MlDsa87(operator(i).auth_key().id()))
			.collect(),
		share_post_transport,
		Transport::MlKem1024 {},
	)
}

fn p256_member(byte: u8) -> AnyKeyId<qos_key_set::role::Operator> {
	p256_quorum_key_id([byte; 32]).to_string().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn boot_standard_rejects_v3_manifests_it_could_not_provision_or_run() {
	let mut zero_manifest_threshold = manifest(Transport::MlKem1024 {});
	zero_manifest_threshold.manifest_set.threshold = 0;

	let mut manifest_threshold_above_members =
		manifest(Transport::MlKem1024 {});
	manifest_threshold_above_members.manifest_set.threshold = 2;

	let mut zero_share_threshold = manifest(Transport::MlKem1024 {});
	zero_share_threshold.share_set.threshold = 0;

	let mut share_threshold_above_members = manifest(Transport::MlKem1024 {});
	share_threshold_above_members.share_set.threshold = 4;

	// A P-256 share post takes shares only from P-256 members.
	let mut too_few_p256_members = manifest(Transport::P256 {});
	too_few_p256_members.share_set.members[0].key_id = p256_member(7);

	// A repeated key id gets one share-post slot.
	let mut too_few_distinct_slots = manifest(Transport::MlKem1024 {});
	too_few_distinct_slots.share_set.threshold = 3;
	too_few_distinct_slots.share_set.members[2].key_id =
		too_few_distinct_slots.share_set.members[1].key_id;

	let mut pivot_env = manifest(Transport::MlKem1024 {});
	pivot_env.pivot.env = Some(EnvVars {
		vars: vec![EnvVar {
			name: "FOO".to_string(),
			value: EnvValue::Plain { value: "bar".to_string() },
		}],
	});

	let mut client_bridge = manifest(Transport::MlKem1024 {});
	client_bridge.pivot.bridge_config =
		vec![BridgeConfig::Client { port: 443, host: None }];

	let mut server_bridge = manifest(Transport::MlKem1024 {});
	server_bridge.pivot.bridge_config = vec![BridgeConfig::Server {
		port: u16::MAX - 1,
		host: "0.0.0.0".to_string(),
	}];

	let cases = [
		(zero_manifest_threshold, ProtocolError::InvalidManifestSetThreshold),
		(
			manifest_threshold_above_members,
			ProtocolError::InvalidManifestSetThreshold,
		),
		(zero_share_threshold, ProtocolError::InvalidShareSetThreshold),
		(
			share_threshold_above_members,
			ProtocolError::InvalidShareSetThreshold,
		),
		(too_few_p256_members, ProtocolError::InvalidShareSetThreshold),
		(too_few_distinct_slots, ProtocolError::InvalidShareSetThreshold),
		(pivot_env, ProtocolError::PivotEnvNotSupported),
		(client_bridge, ProtocolError::EgressNotSupported),
		(server_bridge, ProtocolError::BridgePortOutOfRange),
	];

	for (i, (manifest, error)) in cases.into_iter().enumerate() {
		let enclave = HostedEnclave::start_in_fresh_dir(
			format!("/tmp/boot_v3_rejects_{i}"),
			MockNsm::new(),
		)
		.await;
		let response = enclave.send(&ProtocolMsg::BootStandardRequest {
			manifest_envelope: Box::new(approve(manifest, QUORUM_SEED).into()),
			pivot: PIVOT.to_vec(),
		});
		assert_eq!(
			response,
			ProtocolMsg::ProtocolErrorResponse(error),
			"case {i}"
		);
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn boot_standard_rejects_a_v3_envelope_with_share_set_approvals() {
	let manifest = manifest(Transport::MlKem1024 {});
	let mut envelope = approve(manifest.clone(), QUORUM_SEED);
	envelope.share_set_approvals = vec![ShareApprovalV3::SharePost {
		member: manifest.share_set.members[0].clone(),
		record: "{}".to_string(),
		member_key: String::new(),
		signature: String::new(),
	}];
	let enclave = HostedEnclave::start_in_fresh_dir(
		"/tmp/boot_v3_rejects_share_set_approvals".to_string(),
		MockNsm::new(),
	)
	.await;

	let response = enclave.send(&ProtocolMsg::BootStandardRequest {
		manifest_envelope: Box::new(envelope.into()),
		pivot: PIVOT.to_vec(),
	});

	assert_eq!(
		response,
		ProtocolMsg::ProtocolErrorResponse(ProtocolError::BadShareSetApprovals)
	);
}
