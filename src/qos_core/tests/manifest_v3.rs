//! v3 manifest envelopes: typed JSON nodes, ML-DSA-87 approvals, key tables
//! and P-256 share-set members.

use qos_core::protocol::{
	ProtocolError,
	services::boot::{
		AnyKeyId, ApprovalV3, KeyTableEntry, ManifestEnvelopeV3,
		ManifestSetMemberV3, ManifestSetV3, ManifestV3, ManifestVersionV3,
		NamespaceV3, NitroConfig, PivotConfigV3, RestartPolicy,
		ShareSetMemberV3, ShareSetV3, Transport, VersionedManifestEnvelope,
	},
};
use qos_key_set::{
	OperatorKeys, QuorumKeys, TypedKeyId, base64url,
	context::MANIFEST_APPROVAL,
	legacy::P256KeyId,
	seed::{OperatorSeed, QuorumSeed},
};
use serde_json::{Value, json};

struct Fixture {
	operators: Vec<OperatorKeys>,
	quorum: QuorumKeys,
	p256_member: qos_p256::P256Public,
	p256_id: P256KeyId,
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
	let p256_member = qos_p256::P256Pair::generate().unwrap().public_key();
	let p256_id = P256KeyId::from_public_key(&p256_member);
	Fixture { operators, quorum, p256_member, p256_id }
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
				env: None,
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
						key_id: AnyKeyId::P256(self.p256_id),
					},
				],
			},
			share_post_transport: Transport::P256 {},
			key_forward_transport: Transport::MlKem1024 {},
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

	/// The key table entries of the quorum key and operators `members`, sorted by id.
	fn key_table(&self, members: &[usize]) -> Vec<KeyTableEntry> {
		let mut keys: Vec<(String, String)> = members
			.iter()
			.map(|&i| {
				let key = self.operators[i].auth_key();
				(key.id().key_id().digest_text(), key.key_table_entry())
			})
			.collect();
		let quorum = self.quorum.quorum_key();
		keys.push((
			quorum.id().key_id().digest_text(),
			quorum.key_table_entry(),
		));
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

fn table(mut keys: Vec<(String, String)>) -> Vec<KeyTableEntry> {
	keys.sort();
	keys.iter().map(|(_, entry)| serde_json::from_str(entry).unwrap()).collect()
}

fn envelope(
	manifest: ManifestV3,
	key_table: Vec<KeyTableEntry>,
	manifest_set_approvals: Vec<ApprovalV3>,
) -> ManifestEnvelopeV3 {
	ManifestEnvelopeV3 {
		manifest,
		key_table,
		manifest_set_approvals,
		share_set_approvals: vec![],
	}
}

fn decode(json: &Value) -> std::io::Result<VersionedManifestEnvelope> {
	VersionedManifestEnvelope::try_from_slice_compat(
		&serde_json::to_vec(json).unwrap(),
	)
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

	let json: Value = serde_json::to_value(&received).unwrap();
	let manifest = &json["manifest"];
	assert_eq!(json["type"], "manifestEnvelope");
	assert_eq!(manifest["type"], "manifest");
	assert_eq!(manifest["version"], "v3");
	assert_eq!(manifest["namespace"]["type"], "namespace");
	assert_eq!(manifest["manifestSet"]["type"], "thresholdSet");
	assert_eq!(manifest["shareSet"]["members"][0]["type"], "operator");
	assert_eq!(manifest["pivot"]["type"], "pivot");
	assert_eq!(manifest["enclave"]["type"], "nitro");
	assert_eq!(manifest["enclave"]["pcr1"], qos_hex::encode(&[1; 48]));
	assert_eq!(
		manifest["sharePostTransport"],
		json!({"type": "hpkeP256EphP256"})
	);
	assert_eq!(
		manifest["keyForwardTransport"],
		json!({"type": "hpkeMlKem1024EphMlDsa87"})
	);
	assert_eq!(manifest["pivot"]["hash"], qos_hex::encode(&[7; 32]));
	let quorum_key_id = &manifest["namespace"]["quorumKeyId"];
	assert_eq!(quorum_key_id["type"], "mlDsa87KeyId");
	assert!(!quorum_key_id["id"].as_str().unwrap().contains(':'));
	let p256_member = &manifest["shareSet"]["members"][1]["keyId"];
	assert_eq!(p256_member["type"], "p256KeyId");
	assert!(!p256_member["id"].as_str().unwrap().contains(':'));
	let approval = &json["manifestSetApprovals"][0];
	assert_eq!(approval["type"], "approval");
	assert_eq!(approval["member"]["type"], "operator");
	assert_eq!(approval["signature"]["type"], "coseSign1");
	assert_eq!(json["keyTable"][0]["type"], "coseKey");
}

#[test]
fn an_envelope_with_a_share_set_approval_decodes_and_encodes_unchanged() {
	let f = fixture();
	let hash = f.manifest().manifest_hash();
	let operator = |alias: &str, i: usize| {
		json!({
			"type": "operator",
			"alias": alias,
			"keyId": {
				"type": "mlDsa87KeyId",
				"id": f.operators[i].auth_key().id().key_id().digest_text(),
			},
		})
	};
	let approval = |alias: &str, i: usize| {
		let signature = f.operators[i].sign(MANIFEST_APPROVAL, &hash).unwrap();
		json!({
			"type": "approval",
			"member": operator(alias, i),
			"signature": {
				"type": "coseSign1",
				"value": base64url::encode(&signature.to_cbor()),
			},
		})
	};
	let share_holder = json!({
		"type": "operator",
		"alias": "yubikey",
		"keyId": {
			"type": "p256KeyId",
			"id": f.p256_id.key_id().digest_text(),
		},
	});
	let documented = json!({
		"type": "manifestEnvelope",
		"manifest": {
			"type": "manifest",
			"version": "v3",
			"namespace": {
				"type": "namespace",
				"name": "pq",
				"nonce": 1,
				"quorumKeyId": {
					"type": "mlDsa87KeyId",
					"id": f.quorum.quorum_key().id().key_id().digest_text(),
				},
			},
			"manifestSet": {
				"type": "thresholdSet",
				"threshold": 2,
				"members": [operator("a", 0), operator("b", 1), operator("c", 2)],
			},
			"shareSet": {
				"type": "thresholdSet",
				"threshold": 2,
				"members": [operator("a", 0), share_holder.clone()],
			},
			"sharePostTransport": {"type": "hpkeP256EphP256"},
			"keyForwardTransport": {"type": "hpkeMlKem1024EphMlDsa87"},
			"pivot": {
				"type": "pivot",
				"hash": qos_hex::encode(&[7; 32]),
				"restart": "Never",
				"bridgeConfig": [],
				"debugMode": false,
				"args": [],
			},
			"enclave": {
				"type": "nitro",
				"pcr0": qos_hex::encode(&[0; 48]),
				"pcr1": qos_hex::encode(&[1; 48]),
				"pcr2": qos_hex::encode(&[2; 48]),
				"pcr3": qos_hex::encode(&[3; 48]),
				"awsRootCertificate": qos_hex::encode(&[4; 8]),
				"qosCommit": "abc",
			},
		},
		"manifestSetApprovals": [
			approval("a", 0),
			approval("b", 1),
		],
		"shareSetApprovals": [
			{
				"type": "p256Approval",
				"member": share_holder,
				"publicKey": qos_hex::encode(&f.p256_member.to_bytes()),
				"signature": qos_hex::encode(&[1; 64]),
			},
			{"type": "sharePost", "member": operator("a", 0), "record": "{}",
				"memberKey": "a2V5", "signature": "c2ln"},
		],
		"keyTable": f.key_table(&[0, 1, 2]),
	});

	let VersionedManifestEnvelope::V3(decoded) = decode(&documented).unwrap()
	else {
		panic!("not a v3 envelope");
	};
	assert_eq!(decoded.manifest.manifest_hash(), hash);
	assert_eq!(decoded.check_approvals(), Ok(()));
	assert_eq!(serde_json::to_value(&decoded).unwrap(), documented);
	assert_eq!(through_json(&decoded), decoded);
}

#[test]
fn a_node_without_type_with_an_unknown_type_or_member_or_a_repeated_member_is_rejected()
 {
	let f = fixture();
	let valid = serde_json::to_value(f.envelope(&[0, 1])).unwrap();
	let p256_id = f.p256_id.to_string();
	let edit = |change: &dyn Fn(&mut Value)| {
		let mut json = valid.clone();
		change(&mut json);
		json
	};
	let env = |vars: Value| {
		edit(&|json| {
			json["manifest"]["pivot"]["env"] =
				json!({"type": "envVars", "vars": vars});
		})
	};
	let var = |name: &str| json!({"type": "envVar", "name": name, "value": {"type": "plain", "value": "v"}});

	let bad = [
		edit(&|json| {
			drop(
				json["manifest"]["namespace"]
					.as_object_mut()
					.unwrap()
					.remove("type"),
			);
		}),
		edit(&|json| json["manifest"]["dns"] = json!({"resolvers": []})),
		edit(&|json| json["manifest"]["pivot"]["type"] = json!("namespace")),
		edit(&|json| {
			json["manifest"]["sharePostTransport"] =
				json!({"type": "hpkeX25519"});
		}),
		edit(&|json| {
			json["manifest"]["sharePostTransport"]["extra"] = json!(1);
		}),
		edit(&|json| json["manifest"]["enclave"]["extra"] = json!("1")),
		edit(&|json| json["keyTable"][0]["extra"] = json!("1")),
		edit(&|json| {
			drop(json.as_object_mut().unwrap().remove("shareSetApprovals"));
		}),
		edit(&|json| {
			json["manifest"]["namespace"]["quorumKeyId"] =
				json!(p256_id.clone());
		}),
		edit(&|json| {
			json["manifest"]["shareSet"]["members"][1]["keyId"]["type"] =
				json!("mlKem1024KeyId");
		}),
		edit(&|json| {
			json["manifest"]["manifestSet"]["members"][0]["keyId"]["type"] =
				json!("mlKem1024KeyId");
		}),
		env(json!([var("B"), var("A")])),
		env(json!([var("A"), var("A")])),
		env(json!([{"type": "envVar", "name": "A", "value": "v"}])),
	];
	for json in bad {
		assert!(decode(&json).is_err(), "decoded {json}");
	}
	assert!(decode(&env(json!([var("A"), var("B")]))).is_ok());
	assert!(decode(&valid).is_ok());

	let text = serde_json::to_string(&valid).unwrap();
	for repeated in [
		text.replacen(
			r#""type":"manifestEnvelope""#,
			r#""type":"manifestEnvelope","type":"manifestEnvelope""#,
			1,
		),
		text.replacen(r#""name":"pq""#, r#""name":"pq","n\u0061me":"pq""#, 1),
	] {
		assert_ne!(repeated, text);
		let error = VersionedManifestEnvelope::try_from_slice_compat(
			repeated.as_bytes(),
		)
		.unwrap_err();
		assert!(
			error.to_string().contains("duplicate JSON member name"),
			"{error}"
		);
	}
}

#[test]
fn p256_manifest_approvals_and_manifest_set_members_do_not_decode() {
	let f = fixture();
	let p256_id = f.p256_id.to_string();
	let valid = serde_json::to_value(f.envelope(&[0, 1])).unwrap();

	let mut p256_approval = valid.clone();
	p256_approval["manifestSetApprovals"][0]["member"]["keyId"] =
		json!({ "type": "p256KeyId", "id": p256_id });
	let mut p256_member = valid.clone();
	p256_member["manifest"]["manifestSet"]["members"][0]["keyId"] =
		json!({ "type": "p256KeyId", "id": p256_id });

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
fn key_table_must_hold_exactly_the_named_keys_sorted() {
	let f = fixture();
	let manifest = f.manifest();
	let approvals = vec![f.approval(&manifest, 0), f.approval(&manifest, 1)];
	let table = f.key_table(&[0, 1, 2]);
	let e = |i: usize| table[i].clone();
	let mut unrelated = f.manifest();
	unrelated.manifest_set.members.truncate(2);

	let bad_tables = [
		vec![e(0), e(1), e(2)],
		vec![e(0), e(1), e(2), e(3), e(3)],
		vec![e(1), e(0), e(2), e(3)],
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
fn p256_quorum_key_needs_a_p256_legacy_key_entry_and_p256_share_set_members_none()
 {
	let f = fixture();
	let mut manifest = f.manifest();
	manifest.namespace.quorum_key = AnyKeyId::P256(f.p256_id);
	let approvals = vec![f.approval(&manifest, 0), f.approval(&manifest, 1)];
	let mut entries: Vec<(String, String)> = f
		.operators
		.iter()
		.map(|keys| {
			(
				keys.auth_key().id().key_id().digest_text(),
				keys.auth_key().key_table_entry(),
			)
		})
		.collect();
	let without_quorum_key =
		envelope(manifest.clone(), table(entries.clone()), approvals.clone());
	let legacy_entry = json!({
		"type": "p256LegacyKey",
		"id": { "type": "p256KeyId", "id": f.p256_id.key_id().digest_text() },
		"key": qos_key_set::base64url::encode(&f.p256_member.to_bytes()),
	});
	entries.push((f.p256_id.key_id().digest_text(), legacy_entry.to_string()));

	let envelope = envelope(manifest, table(entries), approvals);
	assert_eq!(through_json(&envelope).check_approvals(), Ok(()));
	assert_eq!(
		without_quorum_key.check_approvals(),
		Err(ProtocolError::InvalidKeyTable)
	);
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
	assert_eq!(
		loaded.transports(),
		(Transport::P256 {}, Transport::MlKem1024 {})
	);
	assert_eq!(loaded.check_approvals(), Ok(()));

	let under_threshold = VersionedManifestEnvelope::V3(f.envelope(&[1]));
	assert_eq!(
		under_threshold.check_approvals(),
		Err(ProtocolError::NotEnoughApprovals)
	);
}
