//! v3 manifest envelopes: typed JSON nodes, ML-DSA-87 approvals, key tables
//! and P-256 share-set members.

use qos_core::protocol::{
	ProtocolError,
	services::boot::{
		AnyKeyId, ApprovalV3, BridgeConfig, EnclaveMode, EnclaveV3,
		KeyTableEntry, ManifestEnvelopeV3, ManifestSetMemberV3, ManifestSetV3,
		ManifestV3, ManifestVersionV3, NamespaceV3, NitroConfig, PivotConfigV3,
		RestartPolicy, ShareSetMemberV3, ShareSetV3, Transport,
		VersionedManifest, VersionedManifestEnvelope, WorkloadName,
		WorkloadsV3,
	},
};
use qos_hex::base64url;
use qos_key_set::{
	OperatorKeys, QuorumKeyId, TypedKeyId, VerifyingKey,
	domain::MANIFEST_APPROVAL,
	legacy::P256KeyId,
	seed::{OperatorSeed, QuorumSeed},
};
use qos_p256::{P256Pair, P256Public};
use serde_json::{Value, json};
use std::io;

struct Fixture {
	operators: Vec<OperatorKeys>,
	quorum: VerifyingKey<QuorumKeyId>,
	p256_member: P256Public,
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
	let quorum = QuorumSeed::from_file_contents(&qos_hex::encode(&[9; 32]))
		.and_then(QuorumSeed::verifying_key)
		.unwrap();
	let p256_member = P256Pair::generate().unwrap().public_key();
	let p256_id = P256KeyId::from_public_key(&p256_member);
	Fixture { operators, quorum, p256_member, p256_id }
}

impl Fixture {
	fn manifest(&self) -> ManifestV3 {
		ManifestV3 {
			version: ManifestVersionV3::V3,
			namespace: NamespaceV3 {
				name: "pq".into(),
				nonce: 1,
				quorum_key: AnyKeyId::MlDsa87(self.quorum.id()),
			},
			workloads: WorkloadsV3::single_pivot(
				WorkloadName::pivot(),
				PivotConfigV3 {
					hash: [7; 32],
					restart: RestartPolicy::Never,
					args: vec![],
					env: None,
				},
			),
			bridge_config: vec![],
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
						key_id: AnyKeyId::MlDsa87(
							self.operators[0].auth_key().id(),
						),
					},
					ShareSetMemberV3 {
						alias: "yubikey".into(),
						key_id: AnyKeyId::P256(self.p256_id),
					},
				],
			},
			share_post_transport: Transport::P256 {},
			key_forward_transport: Transport::MlKem1024P384 {},
			enclave: EnclaveV3::new(
				EnclaveMode::Attested,
				NitroConfig {
					pcr0: vec![0; 48],
					pcr1: vec![1; 48],
					pcr2: vec![2; 48],
					pcr3: vec![3; 48],
					aws_root_certificate: vec![4; 8],
					qos_commit: "abc".into(),
				},
			)
			.unwrap(),
			dns: None,
		}
	}

	fn key_table(&self, members: &[usize]) -> Vec<KeyTableEntry> {
		let mut keys: Vec<_> = members
			.iter()
			.map(|&i| KeyTableEntry::from(self.operators[i].auth_key()))
			.collect();
		keys.push(KeyTableEntry::from(&self.quorum));
		keys.sort_by_key(|entry| base64url::encode(entry.id().digest()));
		keys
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

fn decode(json: &Value) -> io::Result<VersionedManifestEnvelope> {
	VersionedManifestEnvelope::try_from_slice_compat(
		&serde_json::to_vec(json).unwrap(),
	)
}

fn cose_keys(entries: &[KeyTableEntry]) -> Vec<Value> {
	entries
		.iter()
		.map(|entry| {
			let KeyTableEntry::CoseKey { id, key } = entry else {
				panic!("not a coseKey entry");
			};
			json!({
				"type": "coseKey",
				"id": {"type": "mlDsa87KeyId", "id": base64url::encode(id.digest())},
				"key": base64url::encode(key),
			})
		})
		.collect()
}

fn through_json(envelope: &ManifestEnvelopeV3) -> ManifestEnvelopeV3 {
	serde_json::from_slice(&qos_json::to_vec(envelope).unwrap()).unwrap()
}

#[test]
fn documented_workload_manifest_is_canonical() {
	let example = include_str!("../../../docs/boot_standard.md")
		.split_once("## Manifest v3 workloads")
		.unwrap()
		.1
		.split_once("```json\n")
		.unwrap()
		.1
		.lines()
		.next()
		.unwrap();
	let manifest: ManifestV3 = serde_json::from_str(example).unwrap();
	assert_eq!(qos_json::to_vec(&manifest).unwrap(), example.as_bytes());
	assert_eq!(manifest.workloads.name(), "pivot");
	assert_eq!(manifest.enclave.mode(), EnclaveMode::Attested);
	assert_eq!(manifest.bridge_config.len(), 1);
	assert_eq!(manifest.dns.unwrap().resolvers.len(), 1);
}

#[test]
fn workload_names_are_validated_and_signed() {
	let mut envelope = fixture().envelope(&[0, 1]);
	let hash = envelope.manifest.manifest_hash();
	let mut json = serde_json::to_value(&envelope).unwrap();
	let pivot = json["manifest"]["workloads"]["entries"]["pivot"].clone();
	for name in ["", "-a", "a-", "a_b", "A", "é", &"x".repeat(64)] {
		json["manifest"]["workloads"]["entries"] = json!({(name): pivot});
		assert!(decode(&json).is_err(), "{name}");
	}
	for name in ["1", "a-b", &"x".repeat(63)] {
		json["manifest"]["workloads"]["entries"] = json!({(name): pivot});
		assert_eq!(
			decode(&json).unwrap().manifest().workload_name(),
			Some(name),
			"{name}"
		);
	}
	envelope.manifest.workloads = WorkloadsV3::single_pivot(
		"new-name".to_owned().try_into().unwrap(),
		envelope.manifest.workloads.pivot().clone(),
	);
	assert_ne!(envelope.manifest.manifest_hash(), hash);
	assert_eq!(
		envelope.check_approvals(),
		Err(ProtocolError::InvalidManifestApprovalSignature)
	);
}

#[test]
fn v3_debug_mode_follows_enclave_mode() {
	let mut manifest = fixture().manifest();
	let nitro = manifest.enclave.nitro_config().clone();
	for (mode, debug) in
		[(EnclaveMode::Attested, false), (EnclaveMode::Debug, true)]
	{
		manifest.enclave = EnclaveV3::new(mode, nitro.clone()).unwrap();
		let versioned = VersionedManifest::V3(manifest.clone());
		assert_eq!(versioned.debug_mode(), debug);
	}
}

#[test]
fn nitro_pcrs_are_exact_lowercase_sha384_hex() {
	let manifest = fixture().manifest();
	let mut short = manifest.enclave.nitro_config().clone();
	short.pcr0.truncate(47);
	assert_eq!(
		EnclaveV3::new(EnclaveMode::Debug, short),
		Err("expected 48 bytes per Nitro PCR")
	);
	for field in ["pcr0", "pcr1", "pcr2", "pcr3"] {
		for invalid in
			["A".repeat(96), "0".repeat(94), "0".repeat(98), "g".repeat(96)]
		{
			let mut value = serde_json::to_value(&manifest).unwrap();
			value["enclave"][field] = json!(invalid);
			assert!(
				serde_json::from_value::<ManifestV3>(value).is_err(),
				"{field}"
			);
		}
	}
}

#[test]
fn v3_bridges_are_strict_and_empty_lists_are_omitted() {
	let mut json = serde_json::to_value(fixture().manifest()).unwrap();
	assert!(json.get("bridgeConfig").is_none());
	json["bridgeConfig"] = json!([]);
	let empty: ManifestV3 = serde_json::from_value(json).unwrap();
	assert!(serde_json::to_value(empty).unwrap().get("bridgeConfig").is_none());

	let bridges = r#"[{"type":"client","port":443},{"type":"server","port":"443","host":"0.0.0.0"}]"#;
	assert_eq!(
		ManifestV3::parse_bridges(bridges).unwrap(),
		vec![
			BridgeConfig::Client { port: 443, host: None },
			BridgeConfig::Server { port: 443, host: "0.0.0.0".into() },
		]
	);
	let extra =
		r#"[{"type":"server","port":443,"host":"0.0.0.0","extra":true}]"#;
	assert!(ManifestV3::parse_bridges(extra).is_err());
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
				"id": base64url::encode(f.operators[i].auth_key().id().key_id().digest()),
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
			"id": base64url::encode(f.p256_id.key_id().digest()),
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
					"id": base64url::encode(f.quorum.id().key_id().digest()),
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
			"workloads": {"type": "namedWorkloads", "entries": {"pivot": {
				"type": "pivot",
				"hash": qos_hex::encode(&[7; 32]),
				"restart": "never",
				"args": [],
			}}},
			"enclave": {
				"mode": "attested",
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
		"keyTable": cose_keys(&f.key_table(&[0, 1, 2])),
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
#[expect(
	clippy::too_many_lines,
	reason = "one table of rejected envelope edits"
)]
fn invalid_v3_envelopes_do_not_decode() {
	let f = fixture();
	let signed = f.envelope(&[0, 1]);
	let valid = serde_json::to_value(&signed).unwrap();
	let p256_id = f.p256_id.to_string();
	let edit = |change: &dyn Fn(&mut Value)| {
		let mut json = valid.clone();
		change(&mut json);
		json
	};
	let env = |vars: Value| {
		edit(&|json| {
			json["manifest"]["workloads"]["entries"]["pivot"]["env"] =
				json!({"type": "envVars", "vars": vars});
		})
	};
	let var = |name: &str| json!({"type": "envVar", "name": name, "value": {"type": "plain", "value": "v"}});

	let bad = [
		edit(&|j| j["manifest"]["pivot"] = json!({})),
		edit(&|j| j["manifest"]["volumes"] = json!({})),
		edit(&|j| j["manifest"]["workloads"] = json!({})),
		edit(&|j| j["manifest"]["workloads"]["entries"] = json!({})),
		edit(&|j| {
			j["manifest"]["workloads"].as_object_mut().unwrap().remove("type");
		}),
		edit(&|j| j["manifest"]["workloads"]["extra"] = json!(1)),
		edit(&|j| {
			j["manifest"]["workloads"]["entries"]["second"] =
				valid["manifest"]["workloads"]["entries"]["pivot"].clone();
		}),
		edit(&|j| {
			j["manifest"]["enclave"].as_object_mut().unwrap().remove("mode");
		}),
		edit(&|j| j["manifest"]["enclave"]["mode"] = json!("unknown")),
		edit(&|j| {
			j["manifest"]["workloads"]["entries"]["pivot"]["name"] =
				json!("pivot");
		}),
		edit(&|j| {
			j["manifest"]["workloads"]["entries"]["pivot"]["restart"] =
				json!("Never");
		}),
		edit(&|j| {
			j["manifest"]["workloads"]["entries"]["pivot"]["bridgeConfig"] =
				json!([]);
		}),
		edit(&|j| {
			j["manifest"]["workloads"]["entries"]["pivot"]["debugMode"] =
				json!(false);
		}),
		edit(&|j| {
			j["manifest"]["bridgeConfig"] = json!([
				{"type":"server","port":"443","host":"0.0.0.0"},
				{"type":"server","port":443,"host":"127.0.0.1"}
			]);
		}),
		edit(&|j| {
			j["manifest"]["bridgeConfig"] = json!([
				{"type":"client","port":"443","extra":true}
			]);
		}),
		edit(&|json| {
			json["manifestSetApprovals"][0]["member"]["keyId"] =
				json!({ "type": "p256KeyId", "id": p256_id });
		}),
		edit(&|json| {
			json["manifest"]["manifestSet"]["members"][0]["keyId"] =
				json!({ "type": "p256KeyId", "id": p256_id });
		}),
		edit(&|json| {
			json["manifest"]["namespace"]
				.as_object_mut()
				.unwrap()
				.remove("type");
		}),
		edit(&|json| json["manifest"]["dns"] = json!({"resolvers": []})),
		edit(&|json| {
			json["manifest"]["workloads"]["entries"]["pivot"]["type"] =
				json!("namespace");
		}),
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
			json.as_object_mut().unwrap().remove("shareSetApprovals");
		}),
		edit(&|json| {
			json["manifest"]["namespace"]["quorumKeyId"] =
				json!(p256_id.clone());
		}),
		edit(&|json| {
			json["manifest"]["shareSet"]["members"][1]["keyId"]["type"] =
				json!("mlKem1024P384KeyId");
		}),
		edit(&|json| {
			json["manifest"]["manifestSet"]["members"][0]["keyId"]["type"] =
				json!("mlKem1024P384KeyId");
		}),
		env(json!([var("B"), var("A")])),
		env(json!([var("A"), var("A")])),
		env(json!([{"type": "envVar", "name": "A", "value": "v"}])),
	];
	for json in bad {
		assert!(decode(&json).is_err(), "decoded {json}");
	}
	let sorted = env(json!([var("A"), var("B")]));
	assert_eq!(serde_json::to_value(decode(&sorted).unwrap()).unwrap(), sorted);
	assert_eq!(decode(&valid).unwrap(), signed.into());

	let text = serde_json::to_string(&valid).unwrap();
	for repeated in [
		text.replacen(r#""pivot":{"#, r#""p\u0069vot":{},"pivot":{"#, 1),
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
	let mut entries: Vec<_> = f
		.operators
		.iter()
		.map(|keys| KeyTableEntry::from(keys.auth_key()))
		.collect();
	entries.sort_by_key(|entry| base64url::encode(entry.id().digest()));
	let without_quorum_key =
		envelope(manifest.clone(), entries.clone(), approvals.clone());
	entries.push(KeyTableEntry::P256LegacyKey {
		id: *f.p256_id.key_id(),
		key: f.p256_member.to_bytes(),
	});
	entries.sort_by_key(|entry| base64url::encode(entry.id().digest()));

	let envelope = envelope(manifest, entries, approvals);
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
		(Transport::P256 {}, Transport::MlKem1024P384 {})
	);
	assert_eq!(loaded.check_approvals(), Ok(()));
}
