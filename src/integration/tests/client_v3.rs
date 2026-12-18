//! The operator side of a v3 namespace through the `qos_client` binary.

use std::{
	fs::Permissions,
	io::Write as _,
	os::unix::fs::PermissionsExt as _,
	path::Path,
	process::{Command, Output, Stdio},
};

use integration::{
	LOCAL_HOST, PCR3_PRE_IMAGE_PATH, QOS_CLIENT_PATH, QOS_DIST_DIR,
	hosted_enclave::{HostedEnclave, PIVOT, fresh_dir},
};
use qos_core::{
	handles::ephemeral_auth_seed_path,
	protocol::{
		ProtocolPhase,
		msg::ProtocolMsg,
		services::boot::{
			Approval, ManifestV3, QuorumMember, ShareApprovalV3,
			VersionedManifestEnvelope,
		},
	},
};
use qos_key_set::{
	EphemeralKeyId, EphemeralKeys, TypedKeyId, seed::EphemeralSeed,
};
use qos_nsm::{
	mock::{MOCK_ROOT_CERT_DER, MOCK_SECONDS_SINCE_EPOCH, MockNsm},
	nitro::unsafe_attestation_doc_from_der,
};
use qos_p256::{P256Pair, P256Public};
use zeroize::Zeroizing;

const QUORUM_SEED: [u8; 32] = [7; 32];
const ML_KEM: &str = "hpkeMlKem1024EphMlDsa87";
const P256: &str = "hpkeP256EphP256";

fn client(args: &[&str]) -> Output {
	Command::new(QOS_CLIENT_PATH).args(args).output().unwrap()
}

fn client_ok(args: &[&str]) -> String {
	let output = client(args);
	assert!(output.status.success(), "{args:?}: {output:?}");
	String::from_utf8(output.stdout).unwrap()
}

fn path(path: &Path) -> &str {
	path.to_str().unwrap()
}

fn local_inputs<'a>(
	pivot_hash: &'a Path,
	quorum_key: &'a Path,
	manifest_set: &'a Path,
	share_set: &'a Path,
	manifest: &'a Path,
) -> [&'a str; 14] {
	[
		"--qos-release-dir",
		QOS_DIST_DIR,
		"--pcr3-preimage-path",
		PCR3_PRE_IMAGE_PATH,
		"--pivot-hash-path",
		path(pivot_hash),
		"--quorum-key-path",
		path(quorum_key),
		"--manifest-set-dir",
		path(manifest_set),
		"--share-set-dir",
		path(share_set),
		"--manifest-path",
		path(manifest),
	]
}

fn generate_manifest<'a>(
	version: &'a str,
	nonce: &'a str,
	restart_policy: &'a str,
	inputs: [&'a str; 14],
) -> Vec<&'a str> {
	let mut args = vec![
		"generate-manifest",
		"--use-manifest-version",
		version,
		"--nonce",
		nonce,
		"--namespace",
		"pq",
		"--restart-policy",
		restart_policy,
	];
	args.extend(inputs);
	args
}

fn client_with_stdin(args: &[&str], stdin: &str) -> Output {
	let mut child = Command::new(QOS_CLIENT_PATH)
		.args(args)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
	child.wait_with_output().unwrap()
}

#[test]
fn generate_operator_seed_exits_with_an_error_when_its_directory_is_missing() {
	let tmp = fresh_dir("/tmp/client-v3-missing-seed-dir".to_string());
	let tmp = Path::new(&*tmp);
	let missing = tmp.join("missing");
	for (seed, public) in [
		(missing.join("op.seed"), tmp.join("op.pub")),
		(tmp.join("op.seed"), missing.join("op.pub")),
	] {
		let output = client(&[
			"generate-operator-seed",
			"--operator-seed-path",
			path(&seed),
			"--pub-path",
			path(&public),
		]);
		assert_eq!(output.status.code(), Some(1), "{output:?}");
		assert!(
			String::from_utf8_lossy(&output.stderr).contains("FailedToWrite"),
			"{output:?}"
		);
	}
}

#[test]
fn v3_client_commands_exit_with_an_error_on_bad_input() {
	let tmp = fresh_dir("/tmp/client-v3-bad-input".to_string());
	let tmp = Path::new(&*tmp);
	let quorum_key = tmp.join("quorum_key.pub");
	std::fs::write(
		&quorum_key,
		P256Pair::generate().unwrap().public_key().to_hex_bytes(),
	)
	.unwrap();
	let manifest_set = tmp.join("manifest-set");
	std::fs::create_dir_all(&manifest_set).unwrap();
	std::fs::write(manifest_set.join("op1.pub"), b"{\"kty\":\"AKP\"}").unwrap();
	std::fs::write(manifest_set.join("quorum_threshold"), b"1").unwrap();
	let pivot_hash = tmp.join("pivot-hash.txt");
	std::fs::write(&pivot_hash, qos_hex::encode(&qos_crypto::sha_256(PIVOT)))
		.unwrap();
	let inputs = local_inputs(
		&pivot_hash,
		&quorum_key,
		&manifest_set,
		&manifest_set,
		tmp,
	);
	let generate = |transport: &str, key_table: &[&str]| {
		let mut args = generate_manifest("3", "1", "never", inputs);
		args.extend([
			"--share-post-transport",
			transport,
			"--key-forward-transport",
			ML_KEM,
		]);
		args.extend(key_table);
		client(&args)
	};
	let key_table = ["--key-table-path", path(tmp)];

	for (output, error) in [
		(generate("QOS-HPKE-NONE", &key_table), "InvalidTransportArg"),
		(generate(ML_KEM, &[]), "MissingKeyTablePath"),
		(generate(ML_KEM, &key_table), "InvalidKeyRecordFile"),
	] {
		assert_eq!(output.status.code(), Some(1), "{output:?}");
		let printed = [output.stdout.as_slice(), &output.stderr].concat();
		assert!(
			String::from_utf8_lossy(&printed).contains(error),
			"{output:?}"
		);
	}
}

#[tokio::test(flavor = "multi_thread")]
async fn v3_operators_approve_with_ml_dsa_and_post_shares_to_one_time_targets()
{
	operators_boot_and_post_shares("ml-kem", ML_KEM, ML_KEM).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn shares_post_to_one_time_targets_when_the_quorum_key_forwards_over_p256()
 {
	operators_boot_and_post_shares("p256-forward", ML_KEM, P256).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v3_shares_post_to_the_p256_ephemeral_key_when_both_transports_are_p256()
 {
	operators_boot_and_post_shares("p256-shares", P256, P256).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn v3_shares_post_to_the_p256_ephemeral_key_when_the_quorum_key_forwards_over_ml_kem()
 {
	operators_boot_and_post_shares("mixed", P256, ML_KEM).await;
}

async fn operators_boot_and_post_shares(
	case: &str,
	share_post_transport: &str,
	key_forward_transport: &str,
) {
	let tmp = fresh_dir(format!("/tmp/client-v3-{case}"));
	let tmp = Path::new(&*tmp);
	let manifest_set = tmp.join("manifest-set");
	let share_set = tmp.join("share-set");
	let approvals = tmp.join("approvals");
	for dir in [&manifest_set, &share_set, &approvals] {
		std::fs::create_dir_all(dir).unwrap();
	}
	std::fs::write(manifest_set.join("quorum_threshold"), "2").unwrap();
	std::fs::write(share_set.join("quorum_threshold"), "2").unwrap();

	for operator in ["op1", "op2"] {
		let stdout = client_ok(&[
			"generate-operator-seed",
			"--operator-seed-path",
			path(&tmp.join(format!("{operator}.seed"))),
			"--pub-path",
			path(&manifest_set.join(format!("{operator}.pub"))),
		]);
		assert!(
			stdout.contains("Operator auth key id: ml-dsa-87:"),
			"{stdout}"
		);
	}

	let shares =
		qos_crypto::shamir::shares_generate(&QUORUM_SEED, 2, 2).unwrap();
	for (holder, share) in ["holder1", "holder2"].into_iter().zip(&shares) {
		let secret = tmp.join(format!("{holder}.secret"));
		let public = share_set.join(format!("{holder}.pub"));
		client_ok(&[
			"generate-file-key",
			"--master-seed-path",
			path(&secret),
			"--pub-path",
			path(&public),
		]);
		let encrypted =
			P256Public::from_hex_file(&public).unwrap().encrypt(share).unwrap();
		std::fs::write(tmp.join(format!("{holder}.share")), encrypted).unwrap();
		let hex = std::fs::read_to_string(&public).unwrap();
		std::fs::write(&public, format!(" \n{hex}\n")).unwrap();
	}

	let quorum_key = tmp.join("quorum_key.pub");
	let quorum_pair =
		P256Pair::from_master_seed(&Zeroizing::new(QUORUM_SEED)).unwrap();
	std::fs::write(
		&quorum_key,
		format!(
			" \n{}\n",
			qos_hex::encode(&quorum_pair.public_key().to_bytes())
		),
	)
	.unwrap();
	let pivot = tmp.join("pivot");
	std::fs::write(&pivot, PIVOT).unwrap();
	let pivot_hash = tmp.join("pivot-hash.txt");
	std::fs::write(&pivot_hash, qos_hex::encode(&qos_crypto::sha_256(PIVOT)))
		.unwrap();

	let manifest = tmp.join("manifest");
	let key_table = tmp.join("key_table");
	let local_inputs = local_inputs(
		&pivot_hash,
		&quorum_key,
		&manifest_set,
		&share_set,
		&manifest,
	);
	// Approvals of an earlier nonce are ignored.
	for nonce in ["0", "1"] {
		let mut generate =
			generate_manifest("3", nonce, "always", local_inputs);
		generate.extend([
			"--share-post-transport",
			share_post_transport,
			"--key-forward-transport",
			key_forward_transport,
			"--key-table-path",
			path(&key_table),
		]);
		if nonce == "0" {
			generate.extend([
				"--debug-mode",
				"true",
				"--bridge-config",
				r#"[{"type":"server","port":3000,"host":"0.0.0.0"}]"#,
			]);
		}
		client_ok(&generate);
		let json: serde_json::Value =
			serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
		assert_eq!(json["workloads"]["entries"]["pivot"]["type"], "pivot");
		assert_eq!(json["workloads"]["entries"]["pivot"]["restart"], "always");
		if nonce == "0" {
			assert_eq!(json["enclave"]["mode"], "debug");
			assert_eq!(json["bridgeConfig"][0]["port"], "3000");
		} else {
			assert_eq!(json["enclave"]["mode"], "attested");
			assert_eq!(json.get("bridgeConfig"), None);
		}

		for operator in ["op1", "op2"] {
			let seed = tmp.join(format!("{operator}.seed"));
			let mut approve = vec![
				"approve-manifest",
				"--operator-seed-path",
				path(&seed),
				"--alias",
				operator,
				"--manifest-approvals-dir",
				path(&approvals),
				"--unsafe-auto-confirm",
			];
			approve.extend(local_inputs);
			client_ok(&approve);
		}
	}
	operator_reviews_the_manifest(tmp, &local_inputs);
	v2_envelope_skips_v3_approvals(tmp, &share_set, &approvals);
	let legacy = P256Pair::generate().unwrap();
	let legacy_approval = Approval {
		member: QuorumMember {
			alias: "legacy".to_string(),
			pub_key: legacy.public_key().to_bytes(),
		},
		signature: legacy.sign(b"a pre-v3 manifest hash").unwrap(),
	};
	std::fs::write(
		approvals.join("legacy-pq-1.approval"),
		serde_json::to_vec(&legacy_approval).unwrap(),
	)
	.unwrap();

	let envelope = tmp.join("manifest_envelope");
	client_ok(&[
		"generate-manifest-envelope",
		"--manifest-approvals-dir",
		path(&approvals),
		"--manifest-path",
		path(&manifest),
		"--manifest-envelope-path",
		path(&envelope),
		"--key-table-path",
		path(&key_table),
	]);
	let written: serde_json::Value =
		serde_json::from_slice(&std::fs::read(&envelope).unwrap()).unwrap();
	assert_eq!(written["shareSetApprovals"], serde_json::json!([]));

	let enclave_config = serde_json::from_slice::<ManifestV3>(
		&std::fs::read(&manifest).unwrap(),
	)
	.unwrap()
	.enclave
	.nitro_config()
	.clone();
	let nsm = [
		enclave_config.pcr0,
		enclave_config.pcr1,
		enclave_config.pcr2,
		enclave_config.pcr3,
	]
	.into_iter()
	.zip(0..)
	.fold(MockNsm::new(), |nsm, (pcr, index)| nsm.with_pcr(index, pcr));
	let enclave = HostedEnclave::start(tmp, nsm).await;
	let port = enclave.port.to_string();
	let host = ["--host-ip", LOCAL_HOST, "--host-port", &port];
	let root_cert = tmp.join("mock_root.der");
	std::fs::write(&root_cert, MOCK_ROOT_CERT_DER).unwrap();
	let validation_time = MOCK_SECONDS_SINCE_EPOCH.to_string();
	let mock_trust = [
		"--unsafe-attestation-root-cert-path",
		path(&root_cert),
		"--validation-time-override",
		&validation_time,
	];

	if key_forward_transport == ML_KEM {
		let attestation_doc = tmp.join("key_forward_attestation_doc");
		let mut boot_key_fwd = vec![
			"boot-key-fwd",
			"--manifest-envelope-path",
			path(&envelope),
			"--pivot-path",
			path(&pivot),
			"--attestation-doc-path",
			path(&attestation_doc),
		];
		boot_key_fwd.extend(host);
		let refused = client(&boot_key_fwd);
		assert!(!refused.status.success(), "{refused:?}");
		assert!(
			String::from_utf8_lossy(&refused.stdout)
				.contains("MissingKeyForwardTargetPaths"),
			"{refused:?}"
		);
		assert!(!attestation_doc.exists());
		assert_eq!(enclave.phase(), ProtocolPhase::WaitingForBootInstruction);
	}

	let mut boot = vec![
		"boot-standard",
		"--manifest-envelope-path",
		path(&envelope),
		"--pivot-path",
		path(&pivot),
		"--pcr3-preimage-path",
		PCR3_PRE_IMAGE_PATH,
	];
	boot.extend(host);
	boot.extend(mock_trust);
	client_ok(&boot);
	assert!(!enclave.ephemeral_file.exists());
	assert!(!ephemeral_auth_seed_path(&enclave.ephemeral_file).exists());

	if share_post_transport == P256 {
		post_shares_to_the_p256_ephemeral_key(
			tmp,
			&envelope,
			&manifest_set,
			&host,
		);
		assert_eq!(enclave.phase(), ProtocolPhase::QuorumKeyProvisioned);
	} else {
		let post_share = |holder: &str| {
			let secret = tmp.join(format!("{holder}.secret"));
			let share = tmp.join(format!("{holder}.share"));
			let mut post = vec![
				"post-share-to-target",
				"--secret-path",
				path(&secret),
				"--share-path",
				path(&share),
				"--manifest-envelope-path",
				path(&envelope),
				"--pcr3-preimage-path",
				PCR3_PRE_IMAGE_PATH,
				"--manifest-set-dir",
				path(&manifest_set),
				"--alias",
				holder,
				"--unsafe-auto-confirm",
			];
			post.extend(host);
			post.extend(mock_trust);
			client(&post)
		};

		let first = post_share("holder1");
		assert!(first.status.success(), "{first:?}");
		assert!(
			String::from_utf8_lossy(&first.stdout)
				.contains("The quorum key has *not* been reconstructed."),
			"{first:?}"
		);
		let again = post_share("holder1");
		assert!(!again.status.success(), "{again:?}");
		assert!(
			String::from_utf8_lossy(&again.stderr).contains("SharePosted"),
			"{again:?}"
		);
		assert!(!enclave.quorum_file.exists());

		let second = post_share("holder2");
		assert!(second.status.success(), "{second:?}");
		assert!(
			String::from_utf8_lossy(&second.stdout)
				.contains("The quorum key has been reconstructed."),
			"{second:?}"
		);
	}
	assert_eq!(
		std::fs::read_to_string(&enclave.quorum_file).unwrap(),
		qos_hex::encode(&QUORUM_SEED)
	);
	verify_live_keys(tmp, &host, &enclave.ephemeral_file);
	share_holders_approvals_are_recorded(&enclave, &share_set);
}

fn share_holders_approvals_are_recorded(
	enclave: &HostedEnclave,
	share_set: &Path,
) {
	let ProtocolMsg::ManifestEnvelopeResponse { manifest_envelope } =
		enclave.send(&ProtocolMsg::ManifestEnvelopeRequest)
	else {
		panic!("no manifest envelope response");
	};
	let Some(VersionedManifestEnvelope::V3(envelope)) = *manifest_envelope
	else {
		panic!("the enclave holds no v3 manifest envelope");
	};
	let manifest_hash = envelope.manifest.manifest_hash();
	let approvals = &envelope.share_set_approvals;
	assert_eq!(approvals.len(), 2, "{approvals:?}");
	for (approval, holder) in approvals.iter().zip(["holder1", "holder2"]) {
		let key =
			P256Public::from_hex_file(share_set.join(format!("{holder}.pub")))
				.unwrap();
		match approval {
			ShareApprovalV3::P256 { member, public_key, signature } => {
				assert_eq!(member.alias, holder);
				assert_eq!(*public_key, key.to_bytes());
				key.verify(&manifest_hash, signature).unwrap();
			}
			ShareApprovalV3::SharePost {
				member,
				record,
				member_key,
				signature,
			} => {
				assert_eq!(member.alias, holder);
				assert_eq!(
					qos_hex::decode(member_key).unwrap(),
					key.to_bytes()
				);
				let fields: serde_json::Value =
					serde_json::from_str(record).unwrap();
				assert_eq!(
					fields["manifest_hash"],
					qos_hex::base64url::encode(&manifest_hash)
				);
				key.verify(
					record.as_bytes(),
					&qos_hex::decode(signature).unwrap(),
				)
				.unwrap();
			}
			other => panic!("unexpected share approval {other:?}"),
		}
	}
}

fn post_shares_to_the_p256_ephemeral_key(
	tmp: &Path,
	envelope: &Path,
	manifest_set: &Path,
	host: &[&str; 4],
) {
	let attestation_doc = tmp.join("attestation_doc");
	let enclave_envelope = tmp.join("enclave_manifest_envelope");
	let mut get_doc = vec![
		"get-attestation-doc",
		"--attestation-doc-path",
		path(&attestation_doc),
		"--manifest-envelope-path",
		path(&enclave_envelope),
	];
	get_doc.extend(host);
	client_ok(&get_doc);

	for (holder, reconstructed) in
		[("holder1", "*not* been"), ("holder2", "been")]
	{
		let approval = tmp.join(format!("{holder}.approval"));
		let wrapped = tmp.join(format!("{holder}.wrapped"));
		let secret = tmp.join(format!("{holder}.secret"));
		let share = tmp.join(format!("{holder}.share"));
		let re_encrypt = [
			"proxy-re-encrypt-share",
			"--secret-path",
			path(&secret),
			"--share-path",
			path(&share),
			"--attestation-doc-path",
			path(&attestation_doc),
			"--approval-path",
			path(&approval),
			"--eph-wrapped-share-path",
			path(&wrapped),
			"--manifest-envelope-path",
			path(envelope),
			"--pcr3-preimage-path",
			PCR3_PRE_IMAGE_PATH,
			"--manifest-set-dir",
			path(manifest_set),
			"--alias",
			holder,
			"--unsafe-skip-attestation",
			"--unsafe-auto-confirm",
		];
		let mut below_minimum = re_encrypt.to_vec();
		below_minimum.extend(["--min-share-post-transport", ML_KEM]);
		let refused = client(&below_minimum);
		assert!(!refused.status.success(), "{refused:?}");
		assert!(
			String::from_utf8_lossy(&refused.stderr)
				.contains("SharePostTransportBelowMinimum"),
			"{refused:?}"
		);
		assert!(!wrapped.exists());
		client_ok(&re_encrypt);
		let mut post = vec![
			"post-share",
			"--approval-path",
			path(&approval),
			"--eph-wrapped-share-path",
			path(&wrapped),
		];
		post.extend(host);
		let stdout = client_ok(&post);
		assert!(
			stdout.contains(&format!(
				"The quorum key has {reconstructed} reconstructed."
			)),
			"{stdout}"
		);
		if holder == "holder1" {
			let retry = client_ok(&post);
			assert!(
				retry.contains("The quorum key has *not* been reconstructed."),
				"a retried share counts once: {retry}"
			);
		}
	}
}

fn v2_envelope_skips_v3_approvals(
	tmp: &Path,
	share_set: &Path,
	approvals: &Path,
) {
	let manifest = tmp.join("manifest_v2");
	let pivot_hash = tmp.join("pivot-hash.txt");
	let quorum_key = tmp.join("quorum_key.pub");
	let inputs =
		local_inputs(&pivot_hash, &quorum_key, share_set, share_set, &manifest);
	client_ok(&generate_manifest("2", "1", "never", inputs));

	let v3_approval = approvals.join("op1-pq-1.v3.approval");
	let v3_bytes = std::fs::read(&v3_approval).unwrap();
	let v3_at_v2_path = approvals.join("holder1-pq-1.approval");
	let holders = ["holder1", "holder2"];
	let secrets = holders.map(|holder| tmp.join(format!("{holder}.secret")));
	let approve = |i: usize| {
		let mut approve = vec![
			"approve-manifest",
			"--secret-path",
			path(&secrets[i]),
			"--alias",
			holders[i],
			"--manifest-approvals-dir",
			path(approvals),
			"--unsafe-auto-confirm",
		];
		approve.extend(&inputs);
		approve
	};
	for mode in [0o644, 0o200] {
		std::fs::write(&v3_at_v2_path, &v3_bytes).unwrap();
		std::fs::set_permissions(&v3_at_v2_path, Permissions::from_mode(mode))
			.unwrap();
		let output = client(&approve(0));
		assert!(!output.status.success(), "{output:?}");
		assert!(
			String::from_utf8_lossy(&output.stdout).contains("v3 approval"),
			"{output:?}"
		);
		std::fs::set_permissions(&v3_at_v2_path, Permissions::from_mode(0o644))
			.unwrap();
		assert_eq!(std::fs::read(&v3_at_v2_path).unwrap(), v3_bytes);
	}
	std::fs::remove_file(&v3_at_v2_path).unwrap();
	std::fs::copy(
		"./mock/v3_approval_key_id_text.approval",
		approvals.join("op1-pq-0.approval"),
	)
	.unwrap();

	for i in 0..holders.len() {
		client_ok(&approve(i));
	}
	client_ok(&[
		"generate-manifest-envelope",
		"--manifest-approvals-dir",
		path(approvals),
		"--manifest-path",
		path(&manifest),
		"--manifest-envelope-path",
		path(&tmp.join("manifest_envelope_v2")),
	]);
	std::fs::remove_file(approvals.join("op1-pq-0.approval")).unwrap();
}

fn operator_reviews_the_manifest(tmp: &Path, local_inputs: &[&str]) {
	let approvals = tmp.join("interactive-approvals");
	std::fs::create_dir_all(&approvals).unwrap();
	let seed = tmp.join("op1.seed");
	let mut approve = vec![
		"approve-manifest",
		"--operator-seed-path",
		path(&seed),
		"--alias",
		"op1",
		"--manifest-approvals-dir",
		path(&approvals),
	];
	approve.extend(local_inputs);

	let refused = client_with_stdin(&approve, "y\ny\ny\ny\ny\ny\nn\n");
	assert_eq!(refused.status.code(), Some(1), "{refused:?}");
	let stdout = String::from_utf8_lossy(&refused.stdout);
	assert!(stdout.contains("enclave mode: attested"), "{stdout}");
	assert!(!stdout.contains("bridge configuration"), "{stdout}");
	assert_eq!(std::fs::read_dir(&approvals).unwrap().count(), 0);

	let accepted = client_with_stdin(&approve, &"y\n".repeat(11));
	assert!(accepted.status.success(), "{accepted:?}");
	let stdout = String::from_utf8_lossy(&accepted.stdout);
	for shown in [
		"manifest schema version: v3",
		"enclave mode: attested",
		"workload name: pivot",
		"enclave bridge configuration:\n[]",
		"DNS configuration: absent",
		"share post transport",
		"key forward transport",
	] {
		assert!(stdout.contains(shown), "{shown}: {stdout}");
	}
	assert_eq!(std::fs::read_dir(&approvals).unwrap().count(), 1);
}

fn verify_live_keys(tmp: &Path, host: &[&str; 4], ephemeral_file: &Path) {
	let attestation_doc = tmp.join("ephemeral_key_attestation_doc");
	let enclave_envelope = tmp.join("ephemeral_key_manifest_envelope");
	let mut get_doc = vec![
		"get-attestation-doc",
		"--attestation-doc-path",
		path(&attestation_doc),
		"--manifest-envelope-path",
		path(&enclave_envelope),
	];
	get_doc.extend(host);
	client_ok(&get_doc);

	let ephemeral_key = tmp.join("ephemeral_key.pub");
	client_ok(&[
		"get-ephemeral-key-hex",
		"--attestation-doc-path",
		path(&attestation_doc),
		"--ephemeral-key-path",
		path(&ephemeral_key),
	]);
	let document = std::fs::read(&attestation_doc).unwrap();
	let public_key =
		unsafe_attestation_doc_from_der(&document).unwrap().public_key.unwrap();
	let written = P256Public::from_hex_file(&ephemeral_key).unwrap().to_bytes();
	let pair = P256Pair::from_hex_file(ephemeral_file).unwrap();
	assert_eq!(written, pair.public_key().to_bytes());
	let info: serde_json::Value =
		ureq::get(&format!("http://{LOCAL_HOST}:{}/qos/enclave-info", host[3]))
			.call()
			.unwrap()
			.into_json()
			.unwrap();
	assert_eq!(info["ephemeralKey"], qos_hex::encode(&written));
	let auth_key_id = public_key.strip_prefix(written.as_slice()).unwrap();
	let auth_seed = ephemeral_auth_seed_path(ephemeral_file);
	let app =
		EphemeralKeys::from_seed(EphemeralSeed::from_file(auth_seed).unwrap())
			.unwrap();
	let id = EphemeralKeyId::from_cbor(auth_key_id).unwrap();
	assert_eq!(id, app.auth_key().id());
}
