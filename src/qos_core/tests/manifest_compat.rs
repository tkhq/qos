//! Manifests of versions v0, v1 and v2 decode and hash as they always have.

use qos_core::protocol::{
	QosHash,
	services::boot::{
		BridgeConfig, Manifest, ManifestSet, ManifestV0, ManifestV2,
		ManifestVersion, MemberPubKey, Namespace, NitroConfig, PatchSet,
		PivotConfig, PivotConfigV0, PivotConfigV2, PivotEnv, QuorumMember,
		RestartPolicy, ShareSet, VersionedManifest,
	},
};

const MEMBER_KEY: [u8; 130] = [4; 130];

fn namespace() -> Namespace {
	Namespace { name: "compat".into(), nonce: 7, quorum_key: vec![3; 130] }
}

fn members() -> Vec<QuorumMember> {
	vec![QuorumMember { alias: "alice".into(), pub_key: MEMBER_KEY.to_vec() }]
}

fn enclave() -> NitroConfig {
	NitroConfig {
		pcr0: vec![0; 48],
		pcr1: vec![1; 48],
		pcr2: vec![2; 48],
		pcr3: vec![3; 48],
		aws_root_certificate: vec![5; 16],
		qos_commit: "abc".into(),
	}
}

fn patch_set() -> PatchSet {
	PatchSet {
		threshold: 1,
		members: vec![MemberPubKey { pub_key: MEMBER_KEY.to_vec() }],
	}
}

fn assert_round_trip_and_hash(
	manifest: &VersionedManifest,
	label: &str,
	hash: &str,
) {
	let decoded = VersionedManifest::try_from_slice_compat(
		&manifest.to_storage_vec().unwrap(),
	)
	.unwrap();
	assert_eq!(&decoded, manifest);
	assert_eq!(decoded.version_label(), label);
	assert_eq!(qos_hex::encode(&decoded.manifest_hash()), hash);
}

#[test]
fn old_manifests_decode_and_hash_as_before() {
	let v0 = ManifestV0 {
		namespace: namespace(),
		pivot: PivotConfigV0 {
			hash: [9; 32],
			restart: RestartPolicy::Always,
			args: vec!["--a".into()],
		},
		manifest_set: ManifestSet { threshold: 1, members: members() },
		share_set: ShareSet { threshold: 1, members: members() },
		enclave: enclave(),
		patch_set: patch_set(),
	};
	assert_eq!(qos_hex::encode(&v0.qos_hash()), V0_HASH);
	assert_round_trip_and_hash(&v0.into(), "v0", V0_HASH);

	let v1 = Manifest {
		namespace: namespace(),
		pivot: PivotConfig {
			hash: [9; 32],
			restart: RestartPolicy::Never,
			bridge_config: vec![BridgeConfig::Server {
				port: 3000,
				host: "0.0.0.0".into(),
			}],
			debug_mode: false,
			args: vec!["--a".into()],
		},
		manifest_set: ManifestSet { threshold: 1, members: members() },
		share_set: ShareSet { threshold: 1, members: members() },
		enclave: enclave(),
		patch_set: patch_set(),
	};
	assert_round_trip_and_hash(&v1.into(), "v1", V1_HASH);

	let v2 = ManifestV2 {
		version: ManifestVersion::V2,
		namespace: namespace(),
		pivot: PivotConfigV2 {
			hash: [9; 32],
			restart: RestartPolicy::Never,
			bridge_config: vec![],
			debug_mode: true,
			args: vec!["--a".into()],
			env: PivotEnv::new(),
		},
		manifest_set: ManifestSet { threshold: 1, members: members() },
		share_set: ShareSet { threshold: 1, members: members() },
		enclave: enclave(),
		dns: None,
	};
	assert_round_trip_and_hash(&v2.into(), "v2", V2_HASH);
}

const V0_HASH: &str =
	"50ba719915c0526a66cf3c082a4572ae7c7f4eee847289d3475a6fe77a92af10";
const V1_HASH: &str =
	"a7dfa08a56bf3e860400825d0fd900e842c1d48699ea9b80abfa50e658fb9422";
const V2_HASH: &str =
	"759fd31bc5e8e10c5a2b88ca3f5faa360e23c9e3306197932af5bc8a4abe47da";
