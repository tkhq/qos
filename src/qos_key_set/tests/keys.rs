//! Key holders, typed public keys and ids, signatures, targets, envelopes,
//! key tables and seed files.

use qos_key_set::{
	CommitmentDomain, EncryptionKey, Envelope, EphemeralKeyId, EphemeralKeyIds,
	EphemeralKeys, Error, KeyId, KeyTable, OneTimeKey, OperatorKeyId,
	OperatorKeys, QuorumKeyId, QuorumKeys, Signature, SignedTarget, TypedKeyId,
	app_context, attested_ephemeral, base64url,
	context::{
		ContextError, EncryptContext, KEY_FORWARD, KEY_FORWARD_AUTH,
		MANIFEST_APPROVAL, SHARE_APPROVAL, SHARE_POST, SignContext,
	},
	encrypt_to_attested_target, hpke, legacy, operator_key, pcr_commitment_v2,
	quorum_key,
	role::{Quorum, Target},
	seed::{EphemeralSeed, OperatorSeed, QuorumSeed},
};
use sha2::{Digest, Sha256};

const SEED_HEX: &str =
	"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

const APP: SignContext<Quorum> = app_context!("example.com/result/v1");

fn quorum() -> QuorumKeys {
	QuorumKeys::from_seed(QuorumSeed::from_file_contents(SEED_HEX).unwrap())
		.unwrap()
}

fn ephemeral() -> EphemeralKeys {
	EphemeralKeys::from_seed(
		EphemeralSeed::from_file_contents(&format!("eph-seed-v1:{SEED_HEX}"))
			.unwrap(),
	)
	.unwrap()
}

fn operator(byte: u8) -> OperatorKeys {
	let hex = qos_hex::encode(&[byte; 32]);
	OperatorKeys::from_seed(
		OperatorSeed::from_file_contents(&format!("op-seed-v1:{hex}")).unwrap(),
	)
	.unwrap()
}

fn verified_target(
	ctx: EncryptContext<Target>,
) -> (OneTimeKey, EncryptionKey<Target>) {
	let binding = Sha256::digest(b"manifest").into();
	let (one_time, target) = ephemeral().new_target(ctx, &binding).unwrap();
	let key = target.verify(ephemeral().auth_key(), ctx, &binding).unwrap();
	(one_time, key)
}

fn flip(bytes: &[u8], i: usize) -> Vec<u8> {
	let mut bytes = bytes.to_vec();
	bytes[i] ^= 1;
	bytes
}

#[test]
fn signatures_verify_only_for_their_key_context_and_message() {
	let quorum = quorum();
	let sig = quorum.sign(KEY_FORWARD_AUTH, b"message").unwrap();
	let hedged = quorum.sign(KEY_FORWARD_AUTH, b"message").unwrap();
	assert_ne!(hedged, sig);
	quorum.quorum_key().verify(KEY_FORWARD_AUTH, b"message", &hedged).unwrap();
	let parsed = Signature::from_cbor(&sig.to_cbor()).unwrap();
	assert_eq!(parsed, sig);
	quorum.quorum_key().verify(KEY_FORWARD_AUTH, b"message", &parsed).unwrap();
	for (ctx, msg) in [(APP, &b"message"[..]), (KEY_FORWARD_AUTH, b"messagf")] {
		assert_eq!(
			quorum.quorum_key().verify(ctx, msg, &parsed),
			Err(Error::Signature)
		);
	}
	let signer = operator(1);
	for ctx in [MANIFEST_APPROVAL, SHARE_APPROVAL] {
		let approval = signer.sign(ctx, b"manifest").unwrap();
		signer.auth_key().verify(ctx, b"manifest", &approval).unwrap();
		assert_eq!(
			operator(2).auth_key().verify(ctx, b"manifest", &approval),
			Err(Error::Signature)
		);
	}
	let approval = signer.sign(MANIFEST_APPROVAL, b"manifest").unwrap();
	assert_eq!(
		signer.auth_key().verify(SHARE_APPROVAL, b"manifest", &approval),
		Err(Error::Signature)
	);
}

#[test]
fn a_signature_record_with_any_changed_byte_does_not_verify() {
	let quorum = quorum();
	let record = quorum.sign(KEY_FORWARD_AUTH, b"message").unwrap().to_cbor();
	assert_eq!(record.len(), 4700);
	for i in (0..record.len()).step_by(7) {
		let verifies =
			Signature::from_cbor(&flip(&record, i)).is_ok_and(|sig| {
				quorum
					.quorum_key()
					.verify(KEY_FORWARD_AUTH, b"message", &sig)
					.is_ok()
			});
		assert!(!verifies, "byte {i}");
	}
}

#[test]
fn a_target_opens_one_envelope_for_its_context_binding_and_aad() {
	let binding = Sha256::digest(b"manifest").into();
	for (signer, (one_time, target)) in [
		(None, ephemeral().new_target(SHARE_POST, &binding).unwrap()),
		(
			Some(operator(1)),
			operator(1).new_target(SHARE_POST, &binding).unwrap(),
		),
	] {
		let target = SignedTarget::from_cbor(&target.to_cbor()).unwrap();
		let key = match &signer {
			None => target.verify(ephemeral().auth_key(), SHARE_POST, &binding),
			Some(op) => target.verify(op.auth_key(), SHARE_POST, &binding),
		}
		.unwrap();
		assert_eq!(
			target
				.verify(operator(2).auth_key(), SHARE_POST, &binding)
				.unwrap_err(),
			Error::Signature
		);
		let envelope = key.encrypt(b"aad", b"share").unwrap();
		let parsed = Envelope::from_cbor(&envelope.to_cbor()).unwrap();
		assert_eq!(parsed, envelope);
		assert_eq!(
			one_time.decrypt(b"aad", &parsed).unwrap().as_slice(),
			b"share"
		);
	}
}

#[test]
fn an_envelope_does_not_open_for_another_aad_or_any_changed_byte() {
	let (one_time, key) = verified_target(SHARE_POST);
	let envelope = key.encrypt(b"aad", b"share").unwrap();
	assert_eq!(one_time.decrypt(b"aae", &envelope), Err(Error::Decryption));

	let bytes = verified_target(SHARE_POST)
		.1
		.encrypt(b"aad", b"share")
		.unwrap()
		.to_cbor();
	for i in (0..bytes.len()).step_by(97).chain([bytes.len() - 1]) {
		let (one_time, key) = verified_target(SHARE_POST);
		let bytes = key.encrypt(b"aad", b"share").unwrap().to_cbor();
		if let Ok(envelope) = Envelope::from_cbor(&flip(&bytes, i)) {
			assert_eq!(
				one_time.decrypt(b"aad", &envelope),
				Err(Error::Decryption),
				"byte {i}"
			);
		}
	}
}

#[test]
fn an_envelope_sealed_with_key_forward_info_does_not_open_as_share_post() {
	for (sealed_for, opens) in [(SHARE_POST, true), (KEY_FORWARD, false)] {
		let (one_time, key) = verified_target(SHARE_POST);
		let kid = *key.id().key_id().digest();
		let label = sealed_for.label();
		let info = [
			&[
				0xa4, 0x00, 0x09, 0x01, 0x3a, 0x00, 0x01, 0x00, 0x00, 0x02,
				0x58, 0x20,
			][..],
			&kid,
			&[
				0x03,
				0xa2,
				0x00,
				0x06,
				0x01,
				0x60 + u8::try_from(label.len()).unwrap(),
			],
			label.as_bytes(),
		]
		.concat();
		let cose_key =
			qos_key_set::CoseKey::parse(&key.to_cbor(), key.id().key_id())
				.unwrap();
		let (enc, ciphertext) =
			hpke::seal(&cose_key, &info, b"aad", b"share").unwrap();
		let envelope = [
			&[
				0xa5, 0x00, 0x08, 0x01, 0x3a, 0x00, 0x01, 0x00, 0x00, 0x02,
				0x58, 0x20,
			][..],
			&kid,
			&[0x03, 0x59, 0x06, 0x20],
			&enc,
			&[0x04, 0x40 + u8::try_from(ciphertext.len()).unwrap()],
			&ciphertext,
		]
		.concat();
		let envelope = Envelope::from_cbor(&envelope).unwrap();
		let result = one_time.decrypt(b"aad", &envelope);
		if opens {
			assert_eq!(result.unwrap().as_slice(), b"share");
		} else {
			assert_eq!(result, Err(Error::Decryption));
		}
	}
}

#[test]
fn envelope_parsing_rejects_other_labels_alg_and_lengths() {
	let (_, key) = verified_target(SHARE_POST);
	let bytes = key.encrypt(b"", b"").unwrap().to_cbor();
	assert_eq!(bytes.len(), 4 + 6 + 2 + 32 + 4 + 1568 + 2 + 16);
	let mut wrong_type = bytes.clone();
	wrong_type[2] = 0x09;
	let mut other_alg = bytes.clone();
	other_alg[8] = 0x01;
	let mut short_kid = bytes.clone();
	short_kid[11] = 0x1f;
	let mut short_ciphertext = bytes[..bytes.len() - 1].to_vec();
	*short_ciphertext.iter_mut().rev().nth(15).unwrap() = 0x4f;
	for (bad, error) in [
		(wrong_type, Error::Schema),
		(other_alg, Error::Envelope),
		(short_kid, Error::Cbor),
		(short_ciphertext, Error::Envelope),
		([&bytes[..], &[0]].concat(), Error::Cbor),
	] {
		assert_eq!(Envelope::from_cbor(&bad), Err(error));
	}
}

#[test]
fn pinned_keys_load_only_against_their_own_id_and_suite() {
	let quorum = quorum();
	let record = quorum.quorum_key().to_cbor();
	let id = quorum.quorum_key().id();
	assert_eq!(&quorum_key(&id, &record).unwrap(), quorum.quorum_key());
	let other =
		QuorumKeyId::from_cbor(&operator(1).auth_key().id().to_cbor()).unwrap();
	assert_eq!(quorum_key(&other, &record), Err(Error::KeyId));
	let as_operator = OperatorKeyId::from_cbor(&id.to_cbor()).unwrap();
	assert_eq!(operator_key(&as_operator, &record).unwrap().to_cbor(), record);
	let digest = id.to_string().split_once(':').unwrap().1.to_owned();
	let kem = format!("ml-kem-1024:{digest}");
	assert_eq!(kem.parse::<QuorumKeyId>(), Err(Error::KeyId));
	assert_eq!(kem.parse::<EphemeralKeyId>(), Err(Error::KeyId));
	assert!(kem.parse::<KeyId>().is_ok());
}

#[test]
fn a_signed_target_parses_strictly() {
	let binding = Sha256::digest(b"manifest").into();
	let (_, target) = ephemeral().new_target(KEY_FORWARD, &binding).unwrap();
	let bytes = target.to_cbor();
	assert_eq!(bytes.len(), 6353);
	let parsed = SignedTarget::from_cbor(&bytes).unwrap();
	assert_eq!(parsed, target);
	parsed.verify(ephemeral().auth_key(), KEY_FORWARD, &binding).unwrap();
	let mut other_type = bytes.clone();
	other_type[2] = 0x0a;
	let label = b"qos/key-forward/v1";
	let at = bytes.windows(label.len()).position(|w| w == label).unwrap();
	let mut unknown_context = bytes.clone();
	unknown_context[at] = b'x';
	for (bad, error) in [
		(other_type, Error::Schema),
		(unknown_context, Error::Target),
		([&bytes[..], &[0]].concat(), Error::Cbor),
	] {
		assert_eq!(SignedTarget::from_cbor(&bad), Err(error));
	}
}

#[derive(Clone, Copy)]
struct SenderInputs<'a> {
	public_key: &'a [u8],
	user_data: &'a [u8],
	auth_key: &'a [u8],
	target: &'a SignedTarget,
	ctx: EncryptContext<Target>,
	manifest_hash: &'a [u8; 32],
}

impl SenderInputs<'_> {
	fn encrypt(self) -> Result<Envelope, Error> {
		encrypt_to_attested_target(
			self.public_key,
			self.user_data,
			self.auth_key,
			self.target,
			self.ctx,
			self.manifest_hash,
			b"share",
		)
	}
}

fn p256_id() -> legacy::P256KeyId {
	let mut seed = [0u8; 32];
	qos_hex::decode_to_buf(SEED_HEX, &mut seed).unwrap();
	let pair = qos_p256::P256Pair::from_master_seed(&seed).unwrap();
	legacy::P256Public::from_bytes(&pair.public_key().to_bytes()).unwrap().id()
}

#[test]
fn a_sender_encrypts_only_to_a_target_its_attestation_and_manifest_approve() {
	let manifest_hash: [u8; 32] = Sha256::digest(b"manifest").into();
	let enclave = ephemeral();
	let id = enclave.auth_key().id();
	let ids = EphemeralKeyIds::new(p256_id(), Some(id)).to_cbor();
	assert_eq!(ids.len(), 90);
	let auth = enclave.auth_key().to_cbor();
	let (one_time, target) =
		enclave.new_target(SHARE_POST, &manifest_hash).unwrap();
	let base = SenderInputs {
		public_key: &ids,
		user_data: &manifest_hash,
		auth_key: &auth,
		target: &target,
		ctx: SHARE_POST,
		manifest_hash: &manifest_hash,
	};
	let envelope = base.encrypt().unwrap();
	let aad = [manifest_hash.as_slice(), &id.to_cbor()].concat();
	assert_eq!(aad.len(), 73);
	assert_eq!(one_time.decrypt(&aad, &envelope).unwrap().as_slice(), b"share");

	let other_hash: [u8; 32] = Sha256::digest(b"other manifest").into();
	let p256_only = EphemeralKeyIds::new(p256_id(), None).to_cbor();
	let operator_id =
		EphemeralKeyId::from_cbor(&operator(1).auth_key().id().to_cbor())
			.unwrap();
	let operator_ids =
		EphemeralKeyIds::new(p256_id(), Some(operator_id)).to_cbor();
	let operator_key = operator(1).auth_key().to_cbor();
	let (_, operator_target) =
		operator(1).new_target(SHARE_POST, &manifest_hash).unwrap();
	for (i, (inputs, error)) in [
		(SenderInputs { public_key: b"\xff", ..base }, Error::Cbor),
		(SenderInputs { public_key: &id.to_cbor(), ..base }, Error::Schema),
		(SenderInputs { public_key: &p256_only, ..base }, Error::KeyId),
		(SenderInputs { public_key: &operator_ids, ..base }, Error::KeyId),
		(SenderInputs { auth_key: &operator_key, ..base }, Error::KeyId),
		(
			SenderInputs {
				user_data: &other_hash,
				public_key: b"\xff",
				..base
			},
			Error::UserData,
		),
		(
			SenderInputs { user_data: &manifest_hash[..31], ..base },
			Error::UserData,
		),
		(SenderInputs { target: &operator_target, ..base }, Error::Signature),
		(SenderInputs { ctx: KEY_FORWARD, ..base }, Error::Target),
		(
			SenderInputs {
				user_data: &other_hash,
				manifest_hash: &other_hash,
				..base
			},
			Error::Target,
		),
	]
	.into_iter()
	.enumerate()
	{
		assert_eq!(inputs.encrypt(), Err(error), "check {i}");
	}
}

#[test]
fn ephemeral_key_ids_hold_a_p256_id_then_an_optional_ml_dsa_87_id() {
	let auth = ephemeral().auth_key().id();
	let ids = EphemeralKeyIds::new(p256_id(), Some(auth));
	let parsed = EphemeralKeyIds::from_cbor(&ids.to_cbor()).unwrap();
	assert_eq!(parsed, ids);
	assert_eq!(parsed.p256(), p256_id().key_id());
	assert_eq!(parsed.auth(), Some(&auth));
	let p256 = p256_id().to_cbor();
	let ml_dsa = auth.to_cbor();
	let list = |items: &[&[u8]]| {
		let mut out = vec![
			0xa2,
			0x00,
			0x0f,
			0x01,
			0x80 + u8::try_from(items.len()).unwrap(),
		];
		for item in items {
			out.extend_from_slice(item);
		}
		out
	};
	assert_eq!(list(&[&p256, &ml_dsa]), ids.to_cbor());
	assert!(
		EphemeralKeyIds::from_cbor(&list(&[&p256])).unwrap().auth().is_none()
	);
	for bad in [
		list(&[]),
		list(&[&ml_dsa]),
		list(&[&ml_dsa, &p256]),
		list(&[&p256, &ml_dsa, &ml_dsa]),
	] {
		assert_eq!(EphemeralKeyIds::from_cbor(&bad), Err(Error::KeyId));
	}
	let setup = pcr_commitment_v2(CommitmentDomain::Setup, &[0; 32], &ids);
	let live = pcr_commitment_v2(CommitmentDomain::Live, &[0; 32], &ids);
	assert_ne!(setup, live);
}

#[test]
fn a_key_forward_envelope_verifies_against_the_pinned_quorum_key_alone() {
	let (one_time, key) = verified_target(KEY_FORWARD);
	let envelope = key.encrypt(b"aad", b"quorum seed").unwrap().to_cbor();
	let sender = quorum();
	let sig = sender.sign(KEY_FORWARD_AUTH, &envelope).unwrap().to_cbor();
	let pinned =
		QuorumKeyId::from_cbor(&sender.quorum_key().id().to_cbor()).unwrap();
	let record = sender.quorum_key().to_cbor();
	drop(sender);

	let verifier = quorum_key(&pinned, &record).unwrap();
	let sig = Signature::from_cbor(&sig).unwrap();
	verifier.verify(KEY_FORWARD_AUTH, &envelope, &sig).unwrap();
	let other = key.encrypt(b"aad", b"quorum seed").unwrap().to_cbor();
	assert_eq!(
		verifier.verify(KEY_FORWARD_AUTH, &other, &sig),
		Err(Error::Signature)
	);
	let envelope = Envelope::from_cbor(&envelope).unwrap();
	assert_eq!(*one_time.decrypt(b"aad", &envelope).unwrap(), b"quorum seed");
}

#[test]
fn app_contexts_reject_bad_labels_qos_labels_and_labels_over_64_characters() {
	let max = "a".repeat(64);
	let max: &'static str = Box::leak(max.into_boxed_str());
	assert_eq!(SignContext::<Quorum>::app(max).unwrap().label(), max);
	let long: &'static str = Box::leak("a".repeat(65).into_boxed_str());
	for label in ["", "Example", "a b", "a:b", "qos/manifest-approval/v1", long]
	{
		assert_eq!(
			SignContext::<Quorum>::app(label).unwrap_err(),
			ContextError,
			"{label:?}"
		);
	}
}

#[test]
fn the_key_table_gives_keys_only_through_their_pinned_loaders() {
	let quorum = quorum();
	let auth = ephemeral();
	let mut entries = [
		(quorum.quorum_key().id().to_string(), quorum.quorum_key().to_cbor()),
		(auth.auth_key().id().to_string(), auth.auth_key().to_cbor()),
	];
	entries.sort();
	let table = format!(
		"[{}]",
		entries
			.iter()
			.map(|(id, key)| format!(
				r#"{{"id":{{"id":"{id}","type":"mlDsa87KeyId"}},"key":"{}","type":"coseKey"}}"#,
				base64url::encode(key)
			))
			.collect::<Vec<_>>()
			.join(",")
	);
	let quorum_id = quorum.quorum_key().id();
	let ids = [*quorum_id.key_id(), *auth.auth_key().id().key_id()];
	let loaded =
		KeyTable::from_json(table.as_bytes(), &ids, &quorum_id).unwrap();
	let key = loaded.key(quorum_id.key_id()).unwrap();
	assert_eq!(&quorum_key(&quorum_id, key).unwrap(), quorum.quorum_key());
	let auth_id = auth.auth_key().id();
	assert_eq!(
		&attested_ephemeral(&auth_id, loaded.key(auth_id.key_id()).unwrap())
			.unwrap(),
		auth.auth_key()
	);
	assert_eq!(loaded.key(operator(1).auth_key().id().key_id()), None);
	assert_eq!(
		legacy::quorum_key_p256(&quorum_id, key).err(),
		Some(Error::WrongSuite)
	);
}

#[test]
fn seed_files_load_only_as_their_own_kind() {
	let dir = std::env::temp_dir()
		.join(format!("qos_key_set_seed_files_{}", std::process::id()));
	std::fs::create_dir_all(&dir).unwrap();
	let write = |name: &str, contents: &str| {
		let path = dir.join(name);
		std::fs::write(&path, contents).unwrap();
		path
	};
	let bare = write("quorum.key", &format!("{SEED_HEX}\n"));
	let eph = write("ephemeral.key", &format!("eph-seed-v1:{SEED_HEX}"));
	let op = write("operator.seed", &format!("op-seed-v1:{SEED_HEX}\n"));
	let expected: [u8; 32] =
		qos_hex::decode(SEED_HEX).unwrap().try_into().unwrap();

	assert_eq!(QuorumSeed::from_file(&bare).unwrap().as_bytes(), &expected);
	assert_eq!(EphemeralSeed::from_file(&eph).unwrap().as_bytes(), &expected);
	assert_eq!(OperatorSeed::from_file(&op).unwrap().as_bytes(), &expected);
	for path in [&bare, &op] {
		assert_eq!(
			EphemeralSeed::from_file(path).unwrap_err(),
			Error::SeedFile
		);
	}
	for path in [&bare, &eph] {
		assert_eq!(OperatorSeed::from_file(path).unwrap_err(), Error::SeedFile);
	}
	for path in [&eph, &op] {
		assert_eq!(QuorumSeed::from_file(path).unwrap_err(), Error::SeedFile);
	}
	for bad in [
		format!("eph-seed-v2:{SEED_HEX}"),
		format!("EPH-SEED-V1:{SEED_HEX}"),
		format!("eph-seed-v1:{SEED_HEX} "),
		format!("eph-seed-v1:{SEED_HEX}00"),
		format!(" eph-seed-v1:{SEED_HEX}"),
	] {
		let path = write("bad.key", &bad);
		assert_eq!(
			EphemeralSeed::from_file(&path).unwrap_err(),
			Error::SeedFile,
			"{bad:?}"
		);
	}
	std::fs::write(dir.join("binary.key"), [0xff; 76]).unwrap();
	assert_eq!(
		EphemeralSeed::from_file(dir.join("binary.key")).unwrap_err(),
		Error::SeedFile
	);
	assert!(matches!(
		QuorumSeed::from_file(dir.join("absent.key")),
		Err(Error::SeedFileRead(std::io::ErrorKind::NotFound))
	));
	std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_decoder_refuses_cbor_outside_the_deterministic_profile() {
	let nested = |depth: usize| [vec![0x81; depth], vec![0x00]].concat();
	assert_eq!(KeyId::from_cbor(&nested(16)), Err(Error::Schema));
	for bad in [
		nested(17),
		vec![0xf9, 0x00, 0x00],
		vec![0xfb, 0, 0, 0, 0, 0, 0, 0, 0],
		vec![0xf7],
		vec![0xf8, 0x20],
		vec![0x3b, 0x80, 0, 0, 0, 0, 0, 0, 0],
		vec![0x62, 0xff, 0xfe],
		vec![0x5f, 0x40, 0xff],
		vec![0x9f, 0xff],
		vec![0x1c],
		vec![0xff],
		vec![0x59, 0x00, 0x01, 0x00],
		vec![0x5a, 0xff, 0xff, 0xff, 0xff],
		vec![0x82, 0x00],
		vec![],
	] {
		assert_eq!(KeyId::from_cbor(&bad), Err(Error::Cbor), "{bad:02x?}");
	}
	for allowed in [
		vec![0xf4],
		vec![0xf5],
		vec![0xf6],
		vec![0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
		vec![0xc1, 0x00],
	] {
		assert_eq!(
			KeyId::from_cbor(&allowed),
			Err(Error::Schema),
			"{allowed:02x?}"
		);
	}
}

#[test]
fn base64url_round_trips_every_tail_length_and_rejects_non_canonical_text() {
	let bytes: Vec<u8> = (0..=255).collect();
	for len in 0..=bytes.len() {
		let text = base64url::encode(&bytes[..len]);
		assert_eq!(text.len(), len.div_ceil(3) * 4 - (3 - len % 3) % 3);
		assert_eq!(base64url::decode(&text).unwrap(), &bytes[..len]);
	}
	assert_eq!(base64url::encode(b"\xfb\xff"), "-_8");
	for text in [
		"A", "AAAAA", "AB", "AAB", "AA==", "AA AA", "AA+/", "AAA=", "AA\nAA",
		"AAAA\n",
	] {
		assert_eq!(base64url::decode(text), Err(Error::Base64Url), "{text:?}");
	}
}
