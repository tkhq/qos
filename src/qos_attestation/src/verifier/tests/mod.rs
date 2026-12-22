use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_nitro_enclaves_nsm_api::api::AttestationDoc;
use qos_core::protocol::services::boot::{
	ManifestBuilder, ManifestSet, Namespace, NitroConfig, QuorumMember,
	ShareSet, VersionedManifest,
};
use qos_nsm::{
	mock::{MOCK_ATTESTATION_DOC_TIMESTAMP, MOCK_ROOT_CERT_DER},
	nitro,
};
use qos_p256::P256Pair;

use super::*;
use crate::{
	AttestationInputs, NsmProviderExt,
	tests::{enclave_mock_nsm, signed_with_mock_key},
};

mod boots;
mod model;
mod payloads;

const MESSAGE: &[u8] = b"price in cents: 250";
type Measurements = [[u8; 48]; 3];
const IMAGE: Measurements = [[1; 48], [2; 48], [3; 48]];
const OTHER: Measurements = [[4; 48], [5; 48], [6; 48]];

fn at() -> SystemTime {
	UNIX_EPOCH + Duration::from_millis(MOCK_ATTESTATION_DOC_TIMESTAMP)
}

fn pair(n: u8) -> P256Pair {
	P256Pair::from_master_seed(&[n; 32]).unwrap()
}

fn key(signer: &P256Pair) -> PublicKey {
	PublicKey::from_qos_p256_bytes(&signer.public_key().to_bytes()).unwrap()
}

fn sign(signer: &P256Pair, message: &[u8]) -> Signature {
	Signature::from_p256_bytes(&signer.sign(message).unwrap()).unwrap()
}

fn signed(signer: &P256Pair) -> PayloadWithSignature<ExactBytes> {
	PayloadWithSignature::from_exact_bytes(MESSAGE, sign(signer, MESSAGE))
}

fn endorse(signer: &P256Pair, doc: &Attestation) -> QuorumKeyEndorsement {
	let message =
		[Endorser::ENDORSEMENT_MESSAGE_PREFIX, &doc.cose_sign1].concat();
	QuorumKeyEndorsement::from_prefixed_signature(sign(signer, &message))
}

#[derive(Debug)]
struct Peer {
	keys: Vec<PublicKey>,
}

impl Peer {
	fn with_key(signer: &P256Pair) -> Self {
		Self { keys: vec![key(signer)] }
	}
}

impl HasQuorumKey for Peer {
	fn quorum_key(&self) -> &PublicKey {
		&self.keys[0]
	}
	fn additional_quorum_keys(&self) -> &[PublicKey] {
		&self.keys[1..]
	}
}

impl TrustedApp<DirectQuorumKey> for Peer {
	fn trust_policy(&self) -> TrustPolicy<Self, DirectQuorumKey> {
		TrustPolicy::builder(self).quorum_key().build()
	}
}

#[derive(Debug)]
struct Oracle {
	hashes: Vec<ManifestHash>,
}

impl HasManifestHash for Oracle {
	fn manifest_hash(&self) -> &ManifestHash {
		&self.hashes[0]
	}
	fn additional_manifest_hashes(&self) -> &[ManifestHash] {
		&self.hashes[1..]
	}
}

impl TrustedApp<ExactManifest> for Oracle {
	fn trust_policy(&self) -> TrustPolicy<Self, ExactManifest> {
		TrustPolicy::builder(self)
			.exact_manifest()
			.with_test_nitro_root(MOCK_ROOT_CERT_DER)
			.build()
	}
}

#[derive(Debug)]
struct Endorser {
	keys: Vec<PublicKey>,
}

impl Endorser {
	fn with_key(signer: &P256Pair) -> Self {
		Self { keys: vec![key(signer)] }
	}
}

impl HasQuorumKey for Endorser {
	fn quorum_key(&self) -> &PublicKey {
		&self.keys[0]
	}
	fn additional_quorum_keys(&self) -> &[PublicKey] {
		&self.keys[1..]
	}
}

impl EndorsesOwnAttestations for Endorser {
	const ENDORSEMENT_MESSAGE_PREFIX: &'static [u8] =
		b"oracle boot endorsement:";
}

impl TrustedApp<EndorsedBoot> for Endorser {
	fn trust_policy(&self) -> TrustPolicy<Self, EndorsedBoot> {
		TrustPolicy::builder(self)
			.endorsing_quorum_key()
			.with_test_nitro_root(MOCK_ROOT_CERT_DER)
			.build()
	}
}

struct Boot {
	quorum: P256Pair,
	live: P256Pair,
	manifest: Manifest,
	doc: AttestationDoc,
}

impl Boot {
	fn standard() -> Self {
		Self::new(1, 2, &IMAGE, 1)
	}

	fn new(quorum: u8, live: u8, image: &Measurements, nonce: u32) -> Self {
		let quorum = pair(quorum);
		let named = quorum.public_key().to_bytes();
		Self::with_named_key(quorum, live, image, nonce, named)
	}

	fn without_quorum_key() -> Self {
		Self::with_named_key(pair(1), 2, &IMAGE, 1, Vec::new())
	}

	fn with_named_key(
		quorum: P256Pair,
		live: u8,
		image: &Measurements,
		nonce: u32,
		named: Vec<u8>,
	) -> Self {
		let live = pair(live);
		let member = QuorumMember {
			alias: "oracle".into(),
			pub_key: quorum.public_key().to_bytes(),
		};
		let content = ManifestBuilder::v2()
			.namespace(Namespace {
				name: "oracle".into(),
				nonce,
				quorum_key: named,
			})
			.pivot_hash([5; 32])
			.manifest_set(ManifestSet {
				threshold: 1,
				members: vec![member.clone()],
			})
			.share_set(ShareSet { threshold: 1, members: vec![member] })
			.enclave(NitroConfig {
				pcr0: image[0].to_vec(),
				pcr1: image[1].to_vec(),
				pcr2: image[2].to_vec(),
				pcr3: vec![8; 48],
				aws_root_certificate: MOCK_ROOT_CERT_DER.to_vec(),
				qos_commit: "example".into(),
			})
			.build()
			.unwrap();
		let manifest =
			Manifest::from_bytes(&content.to_storage_vec().unwrap()).unwrap();
		let pcrs = content.enclave();
		let inputs = AttestationInputs {
			ephemeral_public_key: live.public_key(),
			manifest_hash: content.manifest_hash(),
			pcr0: pcrs.pcr0.clone(),
			pcr1: pcrs.pcr1.clone(),
			pcr2: pcrs.pcr2.clone(),
			pcr3: pcrs.pcr3.clone(),
		};
		let bytes = enclave_mock_nsm(&inputs, true)
			.request_attestation_doc(
				&inputs.manifest_hash,
				&inputs.ephemeral_public_key,
			)
			.unwrap();
		let doc = nitro::unsafe_attestation_doc_from_der(&bytes).unwrap();
		Self { quorum, live, manifest, doc }
	}

	fn attestation(&self) -> Attestation {
		Attestation::from_nitro_document(&signed_with_mock_key(&self.doc))
			.unwrap()
	}

	fn by_hash(&self) -> Oracle {
		Oracle { hashes: vec![self.manifest.hash] }
	}

	fn proof(&self, app: &Oracle) -> EnclaveProof<Oracle> {
		app.verifier()
			.with_attestation(&self.attestation())
			.with_manifest(&self.manifest)
	}

	fn pending(
		&self,
		app: &Endorser,
		doc: &Attestation,
	) -> AwaitingEndorsement<Endorser> {
		app.verifier().with_attestation(doc).with_manifest(&self.manifest)
	}

	fn endorsed(&self) -> EnclaveProof<Endorser> {
		let doc = self.attestation();
		self.pending(&Endorser::with_key(&self.quorum), &doc)
			.with_quorum_key_endorsement(&endorse(&self.quorum, &doc))
	}
}
