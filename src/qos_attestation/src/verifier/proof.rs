use std::{marker::PhantomData, sync::Arc, time::SystemTime};

use super::{
	Attestation, DirectQuorumKey, EndorsedBoot, ExactManifest, Manifest,
	PayloadWithSignature, PublicKey, QuorumKeyEndorsement, TrustPolicy,
	VerificationError::{self, NoMatchingSigner},
	VerifiedEnclave,
	enclave::{Basis, Boot},
};

/// Start of a proof with a snapshot of the app's pins.
#[must_use]
pub struct Verifier<A, C> {
	pub(super) policy: Arc<TrustPolicy<A, C>>,
}

impl<A, C> Clone for Verifier<A, C> {
	fn clone(&self) -> Self {
		Self { policy: self.policy.clone() }
	}
}

impl<A> Verifier<A, DirectQuorumKey> {
	/// Supply the payload and the quorum key's signature.
	pub fn with_payload<T: Clone>(
		&self,
		payload: &PayloadWithSignature<T>,
	) -> QuorumPayload<A, T> {
		QuorumPayload { policy: self.policy.clone(), payload: payload.clone() }
	}
}

/// A direct signature ready for verification.
#[must_use]
pub struct QuorumPayload<A, T> {
	policy: Arc<TrustPolicy<A, DirectQuorumKey>>,
	payload: PayloadWithSignature<T>,
}

impl<A, T> QuorumPayload<A, T> {
	/// Authenticate the payload. A direct signature carries no time evidence.
	///
	/// # Errors
	/// Fails if there is no unique matching pinned key or decoding fails.
	pub fn verify(&self) -> Result<SignedByQuorumKey<A, T>, VerificationError> {
		let message = self.payload.message();
		let keys = &self.policy.chain.keys;
		let mut matches = keys
			.iter()
			.filter(|key| key.verifies(message, &self.payload.signature));
		let key = matches.next().ok_or(NoMatchingSigner)?;
		// Two pinned composites could share a signing point. A bare
		// signature cannot distinguish their encryption points.
		if matches.any(|other| other != key) {
			return Err(NoMatchingSigner);
		}
		Ok(SignedByQuorumKey {
			payload: self.payload.payload()?,
			key: key.clone(),
			app: PhantomData,
		})
	}
}

/// A Nitro document awaiting its manifest.
#[must_use]
pub struct AwaitingManifest<A, C> {
	policy: Arc<TrustPolicy<A, C>>,
	attestation: Attestation,
}

impl<A> Verifier<A, ExactManifest> {
	/// Supply the Nitro document for the pinned manifest.
	pub fn with_attestation(
		&self,
		attestation: &Attestation,
	) -> AwaitingManifest<A, ExactManifest> {
		AwaitingManifest {
			policy: self.policy.clone(),
			attestation: attestation.clone(),
		}
	}
}

impl<A> Verifier<A, EndorsedBoot> {
	/// Supply the Nitro document covered by the endorsement.
	pub fn with_attestation(
		&self,
		attestation: &Attestation,
	) -> AwaitingManifest<A, EndorsedBoot> {
		AwaitingManifest {
			policy: self.policy.clone(),
			attestation: attestation.clone(),
		}
	}
}

impl<A> AwaitingManifest<A, ExactManifest> {
	/// Supply the manifest to check against the attestation and pinned hashes.
	pub fn with_manifest(&self, manifest: &Manifest) -> EnclaveProof<A> {
		EnclaveProof(Arc::new(Boot {
			attestation: self.attestation.clone(),
			manifest: manifest.clone(),
			basis: Basis::Exact(self.policy.clone()),
		}))
	}
}

impl<A> AwaitingManifest<A, EndorsedBoot> {
	/// Supply the manifest naming the endorsing quorum key.
	pub fn with_manifest(&self, manifest: &Manifest) -> AwaitingEndorsement<A> {
		AwaitingEndorsement {
			policy: self.policy.clone(),
			attestation: self.attestation.clone(),
			manifest: manifest.clone(),
		}
	}
}

/// A boot that requires the pinned quorum key's endorsement.
#[must_use]
pub struct AwaitingEndorsement<A> {
	policy: Arc<TrustPolicy<A, EndorsedBoot>>,
	attestation: Attestation,
	manifest: Manifest,
}

impl<A> AwaitingEndorsement<A> {
	/// Supply the endorsement of the original Nitro document.
	pub fn with_quorum_key_endorsement(
		&self,
		endorsement: &QuorumKeyEndorsement,
	) -> EnclaveProof<A> {
		EnclaveProof(Arc::new(Boot {
			attestation: self.attestation.clone(),
			manifest: self.manifest.clone(),
			basis: Basis::Endorsed(self.policy.clone(), endorsement.clone()),
		}))
	}
}

/// Complete boot evidence. Verify it alone or with an enclave-signed payload.
#[must_use]
pub struct EnclaveProof<A>(Arc<Boot<A>>);

impl<A> Clone for EnclaveProof<A> {
	fn clone(&self) -> Self {
		Self(self.0.clone())
	}
}

impl<A> EnclaveProof<A> {
	/// Verify the boot at its signed issuance time. The caller's `at` is
	/// only an upper bound on that timestamp, checked in milliseconds.
	///
	/// # Errors
	/// Fails if the evidence is invalid or does not satisfy the app's pins.
	pub fn verify(
		&self,
		at: SystemTime,
	) -> Result<VerifiedEnclave<A>, VerificationError> {
		self.0.verify(at, None)
	}

	/// Supply the payload and the enclave live key's signature.
	pub fn with_payload<T: Clone>(
		&self,
		payload: &PayloadWithSignature<T>,
	) -> EnclavePayload<A, T> {
		EnclavePayload { boot: self.0.clone(), payload: payload.clone() }
	}
}

/// A boot and a live-key signature ready for verification together.
#[must_use]
pub struct EnclavePayload<A, T> {
	boot: Arc<Boot<A>>,
	payload: PayloadWithSignature<T>,
}

impl<A, T> EnclavePayload<A, T> {
	/// Verify the boot as in [`EnclaveProof::verify`] and authenticate the
	/// payload under its live key. Only the attestation is dated.
	///
	/// # Errors
	/// Fails if the boot, signature or payload fails verification.
	pub fn verify(
		&self,
		at: SystemTime,
	) -> Result<SignedByEnclaveKey<A, T>, VerificationError> {
		let enclave = self.boot.verify(
			at,
			Some((self.payload.message(), &self.payload.signature)),
		)?;
		Ok(SignedByEnclaveKey { payload: self.payload.payload()?, enclave })
	}
}

/// One uniquely identified pinned quorum key signed the message for this
/// payload. This provides no evidence of a boot or signing time.
#[derive(Debug)]
pub struct SignedByQuorumKey<App, Payload> {
	payload: Payload,
	key: PublicKey,
	app: PhantomData<fn(App) -> App>,
}

impl<App, T> SignedByQuorumKey<App, T> {
	/// Borrow the authenticated value.
	#[must_use]
	pub fn payload(&self) -> &T {
		&self.payload
	}
	/// Take the authenticated value.
	#[must_use]
	pub fn into_payload(self) -> T {
		self.payload
	}
	/// The matching pinned quorum key.
	#[must_use]
	pub fn quorum_key(&self) -> &PublicKey {
		&self.key
	}
}

/// The verified enclave's live key signed the message for this payload.
/// The proof also shows provisioning with the manifest's quorum key, if any.
#[derive(Debug)]
pub struct SignedByEnclaveKey<App, Payload> {
	payload: Payload,
	enclave: VerifiedEnclave<App>,
}

impl<App, T> SignedByEnclaveKey<App, T> {
	/// Borrow the authenticated value.
	#[must_use]
	pub fn payload(&self) -> &T {
		&self.payload
	}
	/// Take the authenticated value.
	#[must_use]
	pub fn into_payload(self) -> T {
		self.payload
	}
	/// The enclave whose key authenticated this message.
	#[must_use]
	pub fn enclave(&self) -> &VerifiedEnclave<App> {
		&self.enclave
	}
}
