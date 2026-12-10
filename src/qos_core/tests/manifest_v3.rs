//! v3 manifest envelopes: ML-DSA-87 approvals, key tables and P-256 share-set
//! members.

use qos_core::protocol::{
	ProtocolError,
	services::boot::{
		ApprovalV3, ManifestEnvelopeV3, ManifestSetMemberV3, ManifestSetV3,
		ManifestV3, ManifestVersionV3, NamespaceV3, NitroConfig, PivotConfigV3,
		PivotEnv, RestartPolicy, ShareSetMemberV3, ShareSetV3, Transport,
		VersionedManifestEnvelope,
	},
};
use qos_key_set::{
	OperatorKeys, QuorumKeys,
	context::MANIFEST_APPROVAL,
	legacy,
	seed::{OperatorSeed, QuorumSeed},
};
use serde_json::{Value, json, value::RawValue};

struct Fixture {
	operators: Vec<OperatorKeys>,
	quorum: QuorumKeys,
	p256_member: legacy::P256Public,
}

fn fixture() -> Fixture {
	let operators = (1..=3u8)
		.map(|i| {
			let seed = format!("op-seed-v1:{}", qos_hex::encode(&[i; 32]));
			OperatorKeys::from_seed(
				OperatorSeed::from_file_contents(&seed).unwrap(),
			)
			.unwrap()
		})
		.collect();
	let quorum = QuorumKeys::from_seed(
		QuorumSeed::from_file_contents(&qos_hex::encode(&[9; 32])).unwrap(),
	)
	.unwrap();
	let p256_member = legacy::P256Public::from_bytes(
		&qos_p256::P256Pair::generate().unwrap().public_key().to_bytes(),
	)
	.unwrap();
	Fixture { operators, quorum, p256_member }
}

impl Fixture {
	/// A 2-of-3 manifest set of the operators, and a share set of operator 0
	/// and a legacy P-256 key.
	fn manifest(&self) -> ManifestV3 {
		ManifestV3 {
			version: ManifestVersionV3::V3,
			namespace: NamespaceV3 {
				name: "pq".into(),
				nonce: 1,
				quorum_key: self
					.quorum
					.quorum_key()
					.id()
					.to_string()
					.parse()
					.unwrap(),
			},
			pivot: PivotConfigV3 {
				hash: [7; 32],
				restart: RestartPolicy::Never,
				bridge_config: vec![],
				debug_mode: false,
				args: vec![],
				env: PivotEnv::new(),
			},
			manifest_set: ManifestSetV3 {
				threshold: 2,
				members: ["a", "b", "c"]
					.iter()
					.zip(&self.operators)
					.map(|(alias, keys)| ManifestSetMemberV3 {
						alias: (*alias).into(),
						key_id: keys.auth_key().id(),
					})
					.collect(),
			},
			share_set: ShareSetV3 {
				threshold: 2,
				members: vec![
					ShareSetMemberV3 {
						alias: "a".into(),
						key_id: self.operators[0]
							.auth_key()
							.id()
							.to_string()
							.parse()
							.unwrap(),
					},
					ShareSetMemberV3 {
						alias: "yubikey".into(),
						key_id: legacy::AnyKeyId::P256(self.p256_member.id()),
					},
				],
			},
			share_post_transport: Transport::P256,
			key_forward_transport: Transport::MlKem1024,
			enclave: NitroConfig {
				pcr0: vec![0; 48],
				pcr1: vec![1; 48],
				pcr2: vec![2; 48],
				pcr3: vec![3; 48],
				aws_root_certificate: vec![4; 8],
				qos_commit: "abc".into(),
			},
			dns: None,
		}
	}

	/// The JWKs of the quorum key and operators `members`, sorted by id.
	fn key_table(&self, members: &[usize]) -> String {
		let mut keys: Vec<(String, String)> = members
			.iter()
			.map(|&i| {
				let key = self.operators[i].auth_key();
				(key.id().to_string(), key.to_jwk())
			})
			.collect();
		let quorum = self.quorum.quorum_key();
		keys.push((quorum.id().to_string(), quorum.to_jwk()));
		table(keys)
	}

	fn approval(&self, manifest: &ManifestV3, signer: usize) -> ApprovalV3 {
		let keys = &self.operators[signer];
		ApprovalV3 {
			member: manifest.manifest_set.members[signer].clone(),
			signature: keys
				.sign(MANIFEST_APPROVAL, &manifest.manifest_hash())
				.unwrap(),
		}
	}

	fn envelope(&self, signers: &[usize]) -> ManifestEnvelopeV3 {
		let manifest = self.manifest();
		envelope(
			manifest.clone(),
			self.key_table(&[0, 1, 2]),
			signers.iter().map(|&i| self.approval(&manifest, i)).collect(),
		)
	}
}

fn table(mut keys: Vec<(String, String)>) -> String {
	keys.sort();
	let jwks: Vec<String> = keys.into_iter().map(|(_, jwk)| jwk).collect();
	format!("[{}]", jwks.join(","))
}

fn envelope(
	manifest: ManifestV3,
	key_table: String,
	manifest_set_approvals: Vec<ApprovalV3>,
) -> ManifestEnvelopeV3 {
	ManifestEnvelopeV3 {
		manifest,
		key_table: RawValue::from_string(key_table).unwrap(),
		manifest_set_approvals,
	}
}

fn through_json(envelope: &ManifestEnvelopeV3) -> ManifestEnvelopeV3 {
	serde_json::from_slice(&qos_json::to_vec(envelope).unwrap()).unwrap()
}

#[test]
fn ml_dsa_87_approvals_from_members_meet_the_threshold() {
	let f = fixture();
	let sent = f.envelope(&[0, 2]);
	let received = through_json(&sent);

	assert_eq!(received.manifest, sent.manifest);
	assert_eq!(
		received.manifest.manifest_hash(),
		sent.manifest.manifest_hash()
	);
	assert_eq!(received.check_approvals(), Ok(()));

	let json: Value = serde_json::to_value(&received.manifest).unwrap();
	assert_eq!(json["version"], "v3");
	assert_eq!(json["sharePostTransport"], "QOS-HPKE-P256-EPH-P256");
	assert_eq!(
		json["keyForwardTransport"],
		"QOS-HPKE-ML-KEM-1024-EPH-ML-DSA-87"
	);
	assert_eq!(
		json["pivot"]["hash"],
		"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
	);
	assert!(
		json["namespace"]["quorumKey"]
			.as_str()
			.unwrap()
			.starts_with("ml-dsa-87:")
	);
	assert!(
		json["shareSet"]["members"][1]["keyId"]
			.as_str()
			.unwrap()
			.starts_with("p256:")
	);
}

#[test]
fn p256_manifest_approvals_and_manifest_set_members_do_not_decode() {
	let f = fixture();
	let p256_id = f.p256_member.id().to_string();
	let valid = serde_json::to_value(f.envelope(&[0, 1])).unwrap();

	let mut p256_approval = valid.clone();
	p256_approval["manifestSetApprovals"][0] = json!({
		"member": { "alias": "a", "keyId": p256_id },
		"signature": qos_hex::encode(&[1; 64]),
	});
	let mut p256_member = valid.clone();
	p256_member["manifest"]["manifestSet"]["members"][0]["keyId"] =
		json!(p256_id);

	for bad in [p256_approval, p256_member] {
		assert!(serde_json::from_value::<ManifestEnvelopeV3>(bad).is_err());
	}
	assert!(serde_json::from_value::<ManifestEnvelopeV3>(valid).is_ok());
}

#[test]
fn approvals_fail_below_threshold_from_outsiders_twice_or_for_another_manifest()
{
	let f = fixture();
	let manifest = f.manifest();
	let mut other = manifest.clone();
	other.namespace.nonce = 2;
	let mut outsider = f.approval(&manifest, 1);
	outsider.member.alias = "mallory".into();
	let mut stale = f.approval(&other, 1);
	stale.member = manifest.manifest_set.members[1].clone();

	let cases = [
		(vec![f.approval(&manifest, 0)], ProtocolError::NotEnoughApprovals),
		(
			vec![f.approval(&manifest, 0), outsider],
			ProtocolError::NotManifestSetMember,
		),
		(
			vec![f.approval(&manifest, 0), stale],
			ProtocolError::InvalidManifestApprovalSignature,
		),
		(
			vec![f.approval(&manifest, 0), f.approval(&manifest, 0)],
			ProtocolError::DuplicateApproval,
		),
	];
	for (approvals, error) in cases {
		let envelope =
			envelope(manifest.clone(), f.key_table(&[0, 1, 2]), approvals);
		assert_eq!(through_json(&envelope).check_approvals(), Err(error));
	}
}

#[test]
fn manifest_set_members_sharing_a_key_are_rejected() {
	let f = fixture();
	let mut manifest = f.manifest();
	manifest.manifest_set.members[2].key_id =
		manifest.manifest_set.members[1].key_id;
	let approvals = vec![f.approval(&manifest, 0), f.approval(&manifest, 1)];

	let envelope = envelope(manifest, f.key_table(&[0, 1]), approvals);
	assert_eq!(
		envelope.check_approvals(),
		Err(ProtocolError::DuplicateQuorumMember)
	);
}

#[test]
fn key_table_must_hold_exactly_the_named_keys_sorted_and_canonical() {
	let f = fixture();
	let manifest = f.manifest();
	let approvals = vec![f.approval(&manifest, 0), f.approval(&manifest, 1)];
	let table = f.key_table(&[0, 1, 2]);
	let entries: Vec<Value> = serde_json::from_str(&table).unwrap();
	let jwk = |i: usize| qos_json::to_string(&entries[i]).unwrap();
	let mut unrelated = f.manifest();
	unrelated.manifest_set.members.truncate(2);
	let jwks = [jwk(0), jwk(1), jwk(2), jwk(3)];

	let bad_tables = [
		format!("[{},{},{}]", jwks[0], jwks[1], jwks[2]),
		format!(
			"[{},{},{},{},{}]",
			jwks[0], jwks[1], jwks[2], jwks[3], jwks[3]
		),
		format!("[{},{},{},{}]", jwks[1], jwks[0], jwks[2], jwks[3]),
		table.replacen(',', ", ", 1),
	];
	for bad in bad_tables {
		let envelope = envelope(manifest.clone(), bad, approvals.clone());
		assert_eq!(
			envelope.check_approvals(),
			Err(ProtocolError::InvalidKeyTable)
		);
	}

	let extra_entry = envelope(unrelated, table, approvals);
	assert_eq!(
		extra_entry.check_approvals(),
		Err(ProtocolError::InvalidKeyTable)
	);
}

#[test]
fn p256_quorum_key_and_share_set_members_have_no_key_table_entry() {
	let f = fixture();
	let mut manifest = f.manifest();
	manifest.namespace.quorum_key = legacy::AnyKeyId::P256(f.p256_member.id());
	let approvals = vec![f.approval(&manifest, 0), f.approval(&manifest, 1)];
	let entries = f
		.operators
		.iter()
		.map(|keys| {
			(keys.auth_key().id().to_string(), keys.auth_key().to_jwk())
		})
		.collect();

	let envelope = envelope(manifest, table(entries), approvals);
	assert_eq!(through_json(&envelope).check_approvals(), Ok(()));
}

#[test]
fn v3_envelope_loads_through_the_versioned_envelope_and_checks_its_approvals() {
	let f = fixture();
	let approved = f.envelope(&[0, 2]);
	let stored = qos_json::to_vec(&approved).unwrap();

	let loaded =
		VersionedManifestEnvelope::try_from_slice_compat(&stored).unwrap();
	let VersionedManifestEnvelope::V3(inner) = &loaded else {
		panic!("expected a v3 envelope, got {loaded:?}");
	};
	assert_eq!(*inner, approved);
	assert_eq!(loaded.to_storage_vec().unwrap(), stored);
	assert_eq!(loaded.manifest_hash(), approved.manifest.manifest_hash());
	assert_eq!(loaded.transports(), (Transport::P256, Transport::MlKem1024));
	assert_eq!(loaded.check_approvals(), Ok(()));

	let under_threshold = VersionedManifestEnvelope::V3(f.envelope(&[1]));
	assert_eq!(
		under_threshold.check_approvals(),
		Err(ProtocolError::NotEnoughApprovals)
	);
}
