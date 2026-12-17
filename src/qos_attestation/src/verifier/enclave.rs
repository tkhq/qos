use std::{
	marker::PhantomData,
	sync::Arc,
	time::{Duration, SystemTime, UNIX_EPOCH},
};

use qos_nsm::nitro::{self, ManifestAttestationInput};

use super::{
	Attestation, EndorsedBoot, ExactManifest, Manifest, ManifestHash,
	PublicKey, QuorumKeyEndorsement, Signature, TrustPolicy,
	VerificationError::{
		self, InvalidAttestation, NoMatchingSigner, TrustRequirementNotMet,
	},
};
use super::{error::invalid_attestation, policy::NitroRoot};
use crate::verify::{check_manifest_binding, verify_document};

/// A genuine, non-debug Nitro enclave satisfying the app's trust policy.
/// PCR17 binds the live key and manifest. PCR18 commits the manifest.
/// The certificate chain was valid at issuance. The boot proof establishes
/// neither current liveness nor the time of a payload signature.
#[derive(Debug)]
pub struct VerifiedEnclave<App> {
	hash: ManifestHash,
	enclave_key: PublicKey,
	attested_at: SystemTime,
	provisioned: Option<PublicKey>,
	app: PhantomData<fn(App) -> App>,
}

impl<App> VerifiedEnclave<App> {
	/// The hash of the manifest the enclave booted.
	#[must_use]
	pub fn manifest_hash(&self) -> ManifestHash {
		self.hash
	}

	/// The live public key for this enclave.
	#[must_use]
	pub fn enclave_key(&self) -> &PublicKey {
		&self.enclave_key
	}

	/// Issuance time signed by Nitro.
	#[must_use]
	pub fn attested_at(&self) -> SystemTime {
		self.attested_at
	}

	/// The quorum key this proof shows the enclave holds. An endorsement
	/// proves provisioning. An exact manifest alone does not. With that
	/// manifest, a live-key signature proves provisioning for a named key.
	#[must_use]
	pub fn provisioned_quorum_key(&self) -> Option<&PublicKey> {
		self.provisioned.as_ref()
	}
}

// Each variant carries all the evidence required by its policy.
pub(super) enum Basis<A> {
	Exact(Arc<TrustPolicy<A, ExactManifest>>),
	Endorsed(Arc<TrustPolicy<A, EndorsedBoot>>, QuorumKeyEndorsement),
}

pub(super) struct Boot<A> {
	pub(super) attestation: Attestation,
	pub(super) manifest: Manifest,
	pub(super) basis: Basis<A>,
}

impl<A> Boot<A> {
	fn verify_attestation(
		&self,
		at: SystemTime,
	) -> Result<(PublicKey, SystemTime), VerificationError> {
		let root = match &self.basis {
			Basis::Exact(policy) => &policy.root,
			Basis::Endorsed(policy, _) => &policy.root,
		};
		let root = match root {
			NitroRoot::Aws => nitro::cert_from_pem(nitro::AWS_ROOT_CERT_PEM)
				.map_err(|_| InvalidAttestation("AWS root"))?,
			#[cfg(any(test, feature = "test-support"))]
			NitroRoot::Test(der) => der.to_vec(),
		};
		// The unverified timestamp only selects the certificate validation
		// second. Use the signed document for the caller's time bound.
		let doc = verify_document(
			&self.attestation.cose_sign1,
			&root,
			self.attestation.claimed_timestamp_ms / 1000,
		)
		.map_err(|e| invalid_attestation(&e))?
		.document;
		let issued = UNIX_EPOCH
			.checked_add(Duration::from_millis(doc.timestamp))
			.ok_or(InvalidAttestation("boot timestamp"))?;
		if issued > at {
			return Err(InvalidAttestation("boot after at"));
		}

		let declared = self.manifest.content.enclave();
		let key = check_manifest_binding(
			&doc,
			ManifestAttestationInput {
				manifest_hash: &self.manifest.hash.0,
				pcr0: &declared.pcr0,
				pcr1: &declared.pcr1,
				pcr2: &declared.pcr2,
				pcr3: &declared.pcr3,
			},
		)
		.map_err(|e| invalid_attestation(&e))?;
		let live_key = PublicKey::from_qos_p256_bytes(key)
			.map_err(|_| InvalidAttestation("live key"))?;
		Ok((live_key, issued))
	}

	pub(super) fn verify(
		&self,
		at: SystemTime,
		payload: Option<(&[u8], &Signature)>,
	) -> Result<VerifiedEnclave<A>, VerificationError> {
		let (enclave_key, attested_at) = self.verify_attestation(at)?;
		let hash = self.manifest.hash;
		let named = &self.manifest.content.namespace().quorum_key;
		let quorum = if named.is_empty() {
			None
		} else {
			Some(PublicKey::from_qos_p256_bytes(named)?)
		};
		let provisioned = match &self.basis {
			Basis::Exact(policy) => {
				if !policy.chain.hashes.contains(&hash) {
					return Err(TrustRequirementNotMet("manifest hash"));
				}
				// QOS releases the committed live key only on provisioning.
				if payload.is_some() { quorum } else { None }
			}
			Basis::Endorsed(policy, endorsement) => {
				let key = quorum
					.as_ref()
					.filter(|key| policy.chain.keys.contains(key))
					.ok_or(TrustRequirementNotMet("quorum key"))?;
				let message =
					[policy.chain.prefix, &self.attestation.cose_sign1]
						.concat();
				if !key.verifies(&message, &endorsement.0) {
					return Err(NoMatchingSigner);
				}
				quorum
			}
		};

		if let Some((message, signature)) = payload
			&& !enclave_key.verifies(message, signature)
		{
			return Err(NoMatchingSigner);
		}
		Ok(VerifiedEnclave {
			hash,
			enclave_key,
			attested_at,
			provisioned,
			app: PhantomData,
		})
	}
}
