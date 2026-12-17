use super::*;
use VerificationError::{
	InvalidAttestation, NoMatchingSigner, TrustRequirementNotMet,
};
use qos_core::protocol::services::boot::{
	Approval, ManifestEnvelopeV2, ManifestV0, PatchSet, PivotConfigV0,
	VersionedManifestEnvelope,
};
use serde_bytes::ByteBuf;

#[test]
fn exact_manifest_rejects_zero_pcr17() {
	let mut boot = Boot::standard();
	boot.doc.pcrs.insert(17, ByteBuf::from(vec![0; 48]));
	let proof = boot.proof(&boot.by_hash()).with_payload(&signed(&boot.live));
	assert_eq!(proof.verify(at()).unwrap_err(), InvalidAttestation("PCR17"));
}

#[test]
fn valid_pcr17_cannot_replace_pcr18() {
	let mut boot = Boot::standard();
	boot.doc.pcrs.insert(18, ByteBuf::from(vec![0; 48]));
	let proof = boot.proof(&boot.by_hash()).with_payload(&signed(&boot.live));
	assert_eq!(proof.verify(at()).unwrap_err(), InvalidAttestation("PCR18"));
}

#[test]
fn exact_manifest_rejects_missing_pcr18() {
	let mut boot = Boot::standard();
	boot.doc.pcrs.remove(&18);
	assert_eq!(
		boot.proof(&boot.by_hash()).verify(at()).unwrap_err(),
		InvalidAttestation("PCR18")
	);
}

#[test]
fn endorsement_cannot_replace_pcr17() {
	let mut boot = Boot::standard();
	boot.doc.pcrs.remove(&17);
	assert_eq!(
		boot.endorsed().verify(at()).unwrap_err(),
		InvalidAttestation("PCR17")
	);
}

#[test]
fn endorsement_rejects_short_pcr17() {
	let mut boot = Boot::standard();
	boot.doc.pcrs.insert(17, ByteBuf::from(vec![0; 32]));
	assert_eq!(
		boot.endorsed().verify(at()).unwrap_err(),
		InvalidAttestation("PCR17")
	);
}

#[test]
fn endorsement_cannot_override_a_conflicting_pcr18() {
	let mut boot = Boot::standard();
	boot.doc.pcrs.insert(18, ByteBuf::from(vec![1; 48]));
	assert_eq!(
		boot.endorsed().verify(at()).unwrap_err(),
		InvalidAttestation("PCR18")
	);
}

#[test]
fn pcr18_cannot_bind_a_rotated_key() {
	let mut boot = Boot::standard();
	let rotated = Boot::new(1, 3, &IMAGE, 1);
	assert_eq!(boot.doc.pcrs[&18], rotated.doc.pcrs[&18]);
	assert_ne!(boot.doc.pcrs[&17], rotated.doc.pcrs[&17]);
	boot.doc.public_key = rotated.doc.public_key;
	let proof = boot.endorsed().with_payload(&signed(&rotated.live));
	assert_eq!(proof.verify(at()).unwrap_err(), InvalidAttestation("PCR17"));
}

#[test]
fn live_signature_without_a_named_quorum_key_proves_no_provisioning() {
	let boot = Boot::without_quorum_key();
	let verified = boot
		.proof(&boot.by_hash())
		.with_payload(&signed(&boot.live))
		.verify(at())
		.unwrap();
	assert_eq!(verified.enclave().provisioned_quorum_key(), None);
}

#[test]
fn endorsement_requires_the_manifest_to_name_the_pinned_key() {
	let boot = Boot::without_quorum_key();
	assert!(matches!(
		boot.endorsed().verify(at()),
		Err(TrustRequirementNotMet(_))
	));
}

#[test]
fn an_endorsement_requires_the_exact_domain_prefix() {
	let boot = Boot::standard();
	let doc = boot.attestation();
	let wrong = QuorumKeyEndorsement::from_prefixed_signature(sign(
		&boot.quorum,
		&doc.cose_sign1,
	));
	let proof = boot
		.pending(&Endorser::with_key(&boot.quorum), &doc)
		.with_quorum_key_endorsement(&wrong);
	assert_eq!(proof.verify(at()).unwrap_err(), NoMatchingSigner);
}

#[test]
fn rotation_requires_the_endorsing_key_to_match_the_manifest() {
	let boot = Boot::standard();
	let second = pair(7);
	let mut app = Endorser::with_key(&boot.quorum);
	app.keys.push(key(&second));
	let doc = boot.attestation();
	let proof = boot
		.pending(&app, &doc)
		.with_quorum_key_endorsement(&endorse(&second, &doc));
	assert_eq!(proof.verify(at()).unwrap_err(), NoMatchingSigner);
}

#[test]
fn a_rotated_manifest_is_identified_in_the_result() {
	let boot = Boot::standard();
	let mut app =
		Oracle { hashes: vec![ManifestHash([0; 32]), boot.manifest.hash] };
	let proof = boot.proof(&app);
	app.hashes.pop();
	assert_eq!(proof.verify(at()).unwrap().manifest_hash(), boot.manifest.hash);
	assert!(matches!(
		boot.proof(&app).verify(at()),
		Err(TrustRequirementNotMet(_))
	));
}

#[test]
fn a_rotated_endorsing_key_must_be_pinned_and_named() {
	let boot = Boot::standard();
	let mut app = Endorser::with_key(&pair(7));
	app.keys.push(key(&boot.quorum));
	let doc = boot.attestation();
	let proof = boot
		.pending(&app, &doc)
		.with_quorum_key_endorsement(&endorse(&boot.quorum, &doc));
	assert_eq!(
		proof.verify(at()).unwrap().provisioned_quorum_key(),
		Some(&key(&boot.quorum))
	);
}

#[test]
fn test_support_alone_does_not_trust_the_mock_root() {
	struct Customer(ManifestHash);
	impl HasManifestHash for Customer {
		fn manifest_hash(&self) -> &ManifestHash {
			&self.0
		}
	}
	impl TrustedApp<ExactManifest> for Customer {
		fn trust_policy(&self) -> TrustPolicy<Self, ExactManifest> {
			TrustPolicy::builder(self).exact_manifest().build()
		}
	}
	let boot = Boot::standard();
	let proof = Customer(boot.manifest.hash)
		.verifier()
		.with_attestation(&boot.attestation())
		.with_manifest(&boot.manifest);
	assert!(matches!(
		proof.verify(at()),
		Err(InvalidAttestation("certificate chain"))
	));
}

#[test]
fn debug_measurements_are_refused_even_when_pinned() {
	let mut image = IMAGE;
	image[1] = [0; 48];
	let boot = Boot::new(1, 2, &image, 1);
	assert_eq!(
		boot.proof(&boot.by_hash()).verify(at()).unwrap_err(),
		InvalidAttestation("PCR0–3 measurements")
	);
}

#[test]
fn nonce_is_refused_even_when_endorsed() {
	let mut boot = Boot::standard();
	boot.doc.nonce = Some(ByteBuf::from(vec![1; 16]));
	assert_eq!(
		boot.endorsed().verify(at()).unwrap_err(),
		InvalidAttestation("nonce")
	);
}

#[test]
fn endorsement_cannot_replace_nitro_authentication() {
	let boot = Boot::standard();
	let mut bytes = boot.attestation().cose_sign1.to_vec();
	*bytes.last_mut().unwrap() ^= 1;
	let doc = Attestation::from_nitro_document(&bytes).unwrap();
	let proof = boot
		.pending(&Endorser::with_key(&boot.quorum), &doc)
		.with_quorum_key_endorsement(&endorse(&boot.quorum, &doc));
	assert_eq!(
		proof.verify(at()).unwrap_err(),
		InvalidAttestation("COSE signature")
	);
}

#[test]
fn reverification_checks_the_supplied_time_again() {
	let boot = Boot::standard();
	let proof = boot.endorsed().with_payload(&signed(&boot.live));
	proof.verify(at()).unwrap();
	assert_eq!(
		proof.verify(at() - Duration::from_millis(1)).unwrap_err(),
		InvalidAttestation("boot after at")
	);
	proof.verify(at() + Duration::from_secs(4_000_000_000)).unwrap();
}

#[test]
fn one_attestation_can_be_checked_with_independent_manifests() {
	let boot = Boot::standard();
	let other = Boot::new(1, 2, &IMAGE, 2);
	let partial =
		boot.by_hash().verifier().with_attestation(&boot.attestation());
	assert_eq!(
		partial.with_manifest(&other.manifest).verify(at()).unwrap_err(),
		InvalidAttestation("manifest hash")
	);
	partial.with_manifest(&boot.manifest).verify(at()).unwrap();
}

fn envelope(boot: &Boot) -> ManifestEnvelopeV2 {
	let VersionedManifest::V2(manifest) = boot.manifest.content.as_ref() else {
		unreachable!()
	};
	let approval = Approval {
		signature: boot.quorum.sign(&boot.manifest.hash.0).unwrap(),
		member: manifest.manifest_set.members[0].clone(),
	};
	ManifestEnvelopeV2 {
		manifest: manifest.clone(),
		manifest_set_approvals: vec![approval],
		share_set_approvals: vec![],
	}
}

#[test]
fn an_envelope_binds_the_manifest_inside_it() {
	let boot = Boot::standard();
	let bytes = VersionedManifestEnvelope::from(envelope(&boot))
		.to_storage_vec()
		.unwrap();
	let manifest = Manifest::from_envelope_bytes(&bytes).unwrap();
	boot.by_hash()
		.verifier()
		.with_attestation(&boot.attestation())
		.with_manifest(&manifest)
		.verify(at())
		.unwrap();
}

#[test]
fn invalid_manifest_approval_is_refused() {
	let boot = Boot::standard();
	let mut envelope = envelope(&boot);
	envelope.manifest_set_approvals[0].signature[0] ^= 1;
	let bytes =
		VersionedManifestEnvelope::from(envelope).to_storage_vec().unwrap();
	assert!(Manifest::from_envelope_bytes(&bytes).is_err());
}

fn manifest_without_bridge_config() -> ManifestV0 {
	let boot = Boot::standard();
	let m = &boot.manifest.content;
	ManifestV0 {
		namespace: m.namespace().clone(),
		pivot: PivotConfigV0 {
			hash: *m.pivot_hash(),
			restart: m.restart(),
			args: vec![],
		},
		manifest_set: m.manifest_set().clone(),
		share_set: m.share_set().clone(),
		enclave: m.enclave().clone(),
		patch_set: PatchSet { threshold: 0, members: vec![] },
	}
}

#[test]
fn binary_manifest_hash_matches_its_borsh_encoding() {
	let content = VersionedManifest::V0(manifest_without_bridge_config());
	let manifest =
		Manifest::from_bytes(&borsh::to_vec(&content).unwrap()).unwrap();
	assert_eq!(manifest.hash.0, content.manifest_hash());
}

#[test]
fn json_manifest_can_commit_to_borsh_bytes() {
	let content =
		VersionedManifest::V1(manifest_without_bridge_config().into());
	let manifest =
		Manifest::from_bytes(&content.to_storage_vec().unwrap()).unwrap();
	assert_eq!(manifest.hash.0, content.manifest_hash());
}

#[test]
fn json_with_an_ambiguous_borsh_hash_preimage_is_refused() {
	let mut manifest = manifest_without_bridge_config();
	manifest.pivot.args = vec!["\u{1}".to_owned(), "\0\0\0\0".to_owned()];
	let content = VersionedManifest::V0(manifest);
	let bytes = content.to_storage_vec().unwrap();
	assert!(VersionedManifest::try_from_slice_compat(&bytes).is_ok());
	assert!(Manifest::from_bytes(&bytes).is_err());
}
