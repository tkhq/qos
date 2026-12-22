//! Exercise the public proof paths against a model of which actors actually
//! have which keys. The expected results depend on that ground truth, not
//! measurements or signatures read back out of the proof.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum World {
	PinnedManifest,
	OtherManifest,
	Stranger,
	NamesOurKey,
	FakeCode,
	WrongAccount,
}

impl World {
	fn boot(self) -> Boot {
		match self {
			Self::PinnedManifest => Boot::standard(),
			Self::OtherManifest => Boot::new(1, 5, &IMAGE, 2),
			Self::Stranger => Boot::new(6, 7, &IMAGE, 1),
			Self::NamesOurKey => Boot::new(1, 8, &IMAGE, 3),
			// Untrusted code can manufacture both commitments and sign with
			// the very key it put in the attestation.
			Self::FakeCode => Boot::new(1, 9, &OTHER, 1),
			Self::WrongAccount => {
				let mut boot = Boot::new(1, 10, &IMAGE, 1);
				boot.doc.pcrs.insert(3, vec![9; 48].into());
				boot
			}
		}
	}

	fn ours(self) -> bool {
		matches!(self, Self::PinnedManifest | Self::OtherManifest)
	}
}

// In every world, try a boot alone and payloads from the intended and
// unrelated signers. Check every field of every accepted conclusion.
fn check<A>(
	proof: &EnclaveProof<A>,
	world: World,
	boot: &Boot,
	endorsed: bool,
	expected: bool,
	live: &PayloadWithSignature<ExactBytes>,
	wrong: &PayloadWithSignature<ExactBytes>,
) {
	let inspect = |enclave: &VerifiedEnclave<A>, provisioned: bool| {
		assert!(world.ours());
		assert_eq!(enclave.manifest_hash(), boot.manifest.hash);
		assert_eq!(enclave.enclave_key(), &key(&boot.live));
		assert_eq!(enclave.attested_at(), at());
		assert_eq!(
			enclave.provisioned_quorum_key().cloned(),
			provisioned.then(|| key(&boot.quorum))
		);
	};
	let result = proof.verify(at());
	assert_eq!(result.is_ok(), expected, "{world:?} boot");
	if let Ok(enclave) = result {
		inspect(&enclave, endorsed);
	}
	let signed = proof.with_payload(live).verify(at());
	assert_eq!(signed.is_ok(), expected, "{world:?} live");
	if let Ok(verified) = signed {
		assert_eq!(verified.payload().as_bytes(), MESSAGE);
		inspect(verified.enclave(), true);
	}
	assert!(
		proof.with_payload(wrong).verify(at()).is_err(),
		"{world:?} wrong key"
	);
}

#[test]
fn every_enclave_chain_accepts_only_the_provable_boot_and_signer() {
	let ours = Boot::standard();
	let exact = ours.by_hash().verifier();
	let endorsed = Endorser::with_key(&ours.quorum).verifier();
	let attacker = pair(11);
	let replay =
		endorse(&ours.quorum, &Boot::new(1, 12, &IMAGE, 1).attestation());
	let wrong = signed(&attacker);
	for world in [
		World::PinnedManifest,
		World::OtherManifest,
		World::Stranger,
		World::NamesOurKey,
		World::FakeCode,
		World::WrongAccount,
	] {
		let boot = world.boot();
		let doc = boot.attestation();
		// Merely naming our key gives the attacker neither the ability to
		// endorse a document nor access to a locked image's live key.
		let owner = if world.ours() || world == World::Stranger {
			&boot.quorum
		} else {
			&attacker
		};
		let live = if matches!(world, World::NamesOurKey | World::WrongAccount)
		{
			signed(&attacker)
		} else {
			signed(&boot.live)
		};

		let pinned = exact.with_attestation(&doc).with_manifest(&boot.manifest);
		let matches_pin = world == World::PinnedManifest;
		check(&pinned, world, &boot, false, matches_pin, &live, &wrong);

		let pending =
			endorsed.with_attestation(&doc).with_manifest(&boot.manifest);
		for (signature, expected) in [
			(&endorse(owner, &doc), world.ours()),
			(&endorse(&pair(13), &doc), false),
			(&replay, false),
		] {
			let proof = pending.with_quorum_key_endorsement(signature);
			check(&proof, world, &boot, true, expected, &live, &wrong);
		}
	}
}

#[test]
fn direct_signatures_require_the_pinned_signer() {
	let ours = Boot::standard();
	let stranger = pair(22);
	let proof = Peer::with_key(&ours.quorum).verifier();
	for signer in [&ours.quorum, &ours.live, &stranger] {
		for message in [MESSAGE, Endorser::ENDORSEMENT_MESSAGE_PREFIX] {
			let payload = PayloadWithSignature::from_exact_bytes(
				message,
				sign(signer, message),
			);
			let result = proof.with_payload(&payload).verify();
			assert_eq!(result.is_ok(), key(signer) == key(&ours.quorum));
			if let Ok(verified) = result {
				assert_eq!(verified.payload().as_bytes(), message);
				assert_eq!(verified.quorum_key(), &key(&ours.quorum));
			}
		}
	}
}
