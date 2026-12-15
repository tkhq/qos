use std::marker::PhantomData;

use super::{ManifestHash, PublicKey, Verifier};

mod sealed {
	pub trait Sealed {}
}

/// One of the supported ways to authenticate an app.
pub trait TrustChain: sealed::Sealed {}

/// A signature made directly by a pinned quorum key.
pub struct DirectQuorumKey {
	pub(super) keys: Vec<PublicKey>,
}

/// A boot identified by a pinned manifest hash and a live-key commitment.
pub struct ExactManifest {
	pub(super) hashes: Vec<ManifestHash>,
}

/// A boot endorsed by the pinned quorum key named in its manifest.
pub struct EndorsedBoot {
	pub(super) keys: Vec<PublicKey>,
	pub(super) prefix: &'static [u8],
}

impl sealed::Sealed for DirectQuorumKey {}
impl sealed::Sealed for ExactManifest {}
impl sealed::Sealed for EndorsedBoot {}
impl<C: sealed::Sealed> TrustChain for C {}

/// The app declares its trust chain and obtains pins independently of the proof.
pub trait TrustedApp<C: TrustChain>: Sized {
	/// Snapshot the required pins, including any alternatives for rotation.
	fn trust_policy(&self) -> TrustPolicy<Self, C>;

	/// Start a proof using only the app's declared policy.
	fn verifier(&self) -> Verifier<Self, C> {
		Verifier { policy: self.trust_policy().into() }
	}
}

/// The app has at least one trusted quorum key.
pub trait HasQuorumKey {
	/// A trusted key.
	fn quorum_key(&self) -> &PublicKey;
	/// Other accepted keys, for example during rotation.
	fn additional_quorum_keys(&self) -> &[PublicKey] {
		&[]
	}
}

/// The app trusts exact manifests, including the code measured by PCR0–2.
/// Each image must satisfy the requirements of [`ManifestHash`].
pub trait HasManifestHash: TrustedApp<ExactManifest> {
	/// A trusted manifest hash.
	fn manifest_hash(&self) -> &ManifestHash;
	/// Other accepted manifest hashes.
	fn additional_manifest_hashes(&self) -> &[ManifestHash] {
		&[]
	}
}

/// Under this exclusive prefix the quorum key signs only its own enclave's
/// exact Nitro document and vouches for the code, manifest, live key and
/// provisioning.
pub trait EndorsesOwnAttestations:
	HasQuorumKey + TrustedApp<EndorsedBoot>
{
	/// Nonempty domain prefix prepended to the original COSE bytes.
	const ENDORSEMENT_MESSAGE_PREFIX: &'static [u8];
}

/// The pins for one app and one trust chain.
pub struct TrustPolicy<A, C> {
	pub(super) chain: C,
	pub(super) root: NitroRoot,
	app: PhantomData<fn(A) -> A>,
}

pub(super) enum NitroRoot {
	Aws,
	#[cfg(any(test, feature = "test-support"))]
	Test(&'static [u8]),
}

/// Select the pins required by the app's declared chain.
#[must_use]
pub struct ChainBuilder<'a, A, C> {
	app: &'a A,
	chain: PhantomData<C>,
}

/// A complete selection of pins.
#[must_use]
pub struct PolicyBuilder<A, C>(TrustPolicy<A, C>);

impl<A: TrustedApp<C>, C: TrustChain> TrustPolicy<A, C> {
	/// Begin declaring a policy inside [`TrustedApp::trust_policy`].
	pub fn builder(app: &A) -> ChainBuilder<'_, A, C> {
		ChainBuilder { app, chain: PhantomData }
	}
}

impl<A, C> ChainBuilder<'_, A, C> {
	fn select(chain: C) -> PolicyBuilder<A, C> {
		PolicyBuilder(TrustPolicy {
			chain,
			root: NitroRoot::Aws,
			app: PhantomData,
		})
	}
}

fn keys(app: &impl HasQuorumKey) -> Vec<PublicKey> {
	let mut keys = vec![app.quorum_key().clone()];
	keys.extend_from_slice(app.additional_quorum_keys());
	keys
}

impl<A: HasQuorumKey> ChainBuilder<'_, A, DirectQuorumKey> {
	/// Require a direct signature by a pinned quorum key.
	pub fn quorum_key(self) -> PolicyBuilder<A, DirectQuorumKey> {
		Self::select(DirectQuorumKey { keys: keys(self.app) })
	}
}

impl<A: HasManifestHash> ChainBuilder<'_, A, ExactManifest> {
	/// Require a pinned manifest and its live-key commitment.
	pub fn exact_manifest(self) -> PolicyBuilder<A, ExactManifest> {
		let mut hashes = vec![*self.app.manifest_hash()];
		hashes.extend_from_slice(self.app.additional_manifest_hashes());
		Self::select(ExactManifest { hashes })
	}
}

impl<A: EndorsesOwnAttestations> ChainBuilder<'_, A, EndorsedBoot> {
	/// Require an endorsement of the attestation by a pinned quorum key.
	pub fn endorsing_quorum_key(self) -> PolicyBuilder<A, EndorsedBoot> {
		let prefix = const {
			assert!(
				!A::ENDORSEMENT_MESSAGE_PREFIX.is_empty(),
				"empty endorsement prefix"
			);
			A::ENDORSEMENT_MESSAGE_PREFIX
		};
		Self::select(EndorsedBoot { keys: keys(self.app), prefix })
	}
}

impl<A, C> PolicyBuilder<A, C> {
	/// Finish the app's policy.
	#[must_use]
	pub fn build(self) -> TrustPolicy<A, C> {
		self.0
	}
}

#[cfg(any(test, feature = "test-support"))]
impl<A> PolicyBuilder<A, ExactManifest> {
	/// Use a synthetic Nitro root in a test app only.
	pub fn with_test_nitro_root(mut self, root_der: &'static [u8]) -> Self {
		self.0.root = NitroRoot::Test(root_der);
		self
	}
}

#[cfg(any(test, feature = "test-support"))]
impl<A> PolicyBuilder<A, EndorsedBoot> {
	/// Use a synthetic Nitro root in a test app only.
	pub fn with_test_nitro_root(mut self, root_der: &'static [u8]) -> Self {
		self.0.root = NitroRoot::Test(root_der);
		self
	}
}
