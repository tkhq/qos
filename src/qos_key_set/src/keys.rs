#[cfg(feature = "client")]
use crate::OperatorKeyId;
use crate::{
	CoseKey, Error, Signature,
	alg::KeyUse,
	derive::derive,
	domain::SigningDomain,
	key_id::{EphemeralKeyId, QuorumKeyId, SigningKeyId},
	seed::{EphemeralSeed, QuorumSeed},
	signature::signing_input,
};
use qos_crypto::ml_dsa::{self, SigningKey};
use std::fmt;
use zeroize::Zeroizing;

mod target;
pub use target::{OneTimeDecryptionKey, SignedTarget, VerifiedTarget};

/// The public key of a signing role.
#[derive(Clone)]
pub struct VerifyingKey<Id: SigningKeyId> {
	key: ml_dsa::VerifyingKey,
	id: Id,
}

impl<Id: SigningKeyId> VerifyingKey<Id> {
	fn from_signing_key(signing: &SigningKey) -> Result<Self, Error> {
		let key = signing.verifying_key();
		let id = Id::try_from(CoseKey::MlDsa87(key.clone()).key_id())?;
		Ok(Self { key, id })
	}

	/// Load a key against a trusted ID. The ID type determines the signing role.
	///
	/// # Errors
	///
	/// Rejects invalid records, mismatched IDs and legacy P-256 keys.
	/// For legacy keys, use [`crate::legacy::quorum_key_p256`].
	pub fn from_pinned(id: &Id, record: &[u8]) -> Result<Self, Error> {
		if id.key_id().suite().supports(KeyUse::LegacyP256) {
			return Err(Error::WrongSuite);
		}
		let CoseKey::MlDsa87(key) = CoseKey::parse(record, id.key_id())? else {
			return Err(Error::WrongSuite);
		};
		Ok(Self { key, id: *id })
	}

	/// The key id.
	#[must_use]
	pub fn id(&self) -> Id {
		self.id
	}

	/// The key record in deterministic CBOR.
	#[must_use]
	pub fn to_cbor(&self) -> Vec<u8> {
		CoseKey::MlDsa87(self.key.clone()).to_cbor()
	}

	/// Verify a signature made with this key for `domain`.
	///
	/// # Errors
	///
	/// Returns an error if the signature is invalid for this key, message or
	/// domain.
	pub fn verify(
		&self,
		domain: SigningDomain<Id>,
		msg: &[u8],
		sig: &Signature,
	) -> Result<(), Error> {
		let signature = sig.signature_for(&self.id)?;
		let input = signing_input(&self.id, domain, msg);
		self.key.verify(&input, signature).map_err(|_| Error::Signature)
	}
}

impl<Id: SigningKeyId> PartialEq for VerifyingKey<Id> {
	fn eq(&self, other: &Self) -> bool {
		self.id == other.id
	}
}

impl<Id: SigningKeyId> Eq for VerifyingKey<Id> {}

impl<Id: SigningKeyId> fmt::Debug for VerifyingKey<Id> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_tuple("VerifyingKey").field(self.id.key_id()).finish()
	}
}

impl QuorumSeed {
	fn derive_public(&self) -> Result<VerifyingKey<QuorumKeyId>, Error> {
		let seed = derive(self.as_bytes(), b"qos_key_set/v1/quorum/ml-dsa-87")?;
		VerifyingKey::from_signing_key(&SigningKey::from_seed(&seed))
	}

	/// Derive the quorum verification key and zeroize the seed.
	///
	/// # Errors
	///
	/// Returns an error if key derivation fails.
	pub fn verifying_key(self) -> Result<VerifyingKey<QuorumKeyId>, Error> {
		self.derive_public()
	}

	/// Check that the seed derives the quorum key with the `expected` ID,
	/// such as a forwarded seed against the ID pinned in the manifest.
	///
	/// # Errors
	///
	/// Returns [`Error::KeyId`] if the seed derives a different key, or an
	/// error if key derivation fails.
	pub fn check_id(&self, expected: &QuorumKeyId) -> Result<(), Error> {
		if self.derive_public()?.id() == *expected {
			Ok(())
		} else {
			Err(Error::KeyId)
		}
	}
}

/// The per-boot ephemeral auth key.
pub struct EphemeralKeys {
	signing: SigningKey,
	public: VerifyingKey<EphemeralKeyId>,
}

impl EphemeralKeys {
	/// Generate a fresh in-memory key for provisioning.
	///
	/// # Errors
	///
	/// Returns an error if randomness or derivation fails.
	pub fn generate() -> Result<Self, Error> {
		let mut seed = Zeroizing::new([0u8; 32]);
		getrandom::fill(&mut seed[..]).map_err(|_| Error::Crypto)?;
		Self::derive(&seed)
	}

	/// Derive the ephemeral auth key.
	///
	/// # Errors
	///
	/// Returns an error if key derivation fails.
	#[expect(
		clippy::needless_pass_by_value,
		reason = "taking the seed drops and zeroizes it once the key is derived"
	)]
	pub fn from_seed(seed: EphemeralSeed) -> Result<Self, Error> {
		Self::derive(seed.as_bytes())
	}

	fn derive(seed: &[u8; 32]) -> Result<Self, Error> {
		let signing_seed = derive(seed, b"qos_key_set/v1/ephemeral/ml-dsa-87")?;
		let signing = SigningKey::from_seed(&signing_seed);
		let public = VerifyingKey::from_signing_key(&signing)?;
		Ok(Self { signing, public })
	}

	/// The ephemeral auth key.
	#[must_use]
	pub fn auth_key(&self) -> &VerifyingKey<EphemeralKeyId> {
		&self.public
	}
}

/// The operator auth key.
#[cfg(feature = "client")]
pub struct OperatorKeys {
	signing: SigningKey,
	public: VerifyingKey<OperatorKeyId>,
}

#[cfg(feature = "client")]
impl OperatorKeys {
	/// Derive the operator auth key.
	///
	/// # Errors
	///
	/// Returns an error if key derivation fails.
	#[expect(
		clippy::needless_pass_by_value,
		reason = "taking the seed drops and zeroizes it once the key is derived"
	)]
	pub fn from_seed(seed: crate::seed::OperatorSeed) -> Result<Self, Error> {
		let signing_seed =
			derive(seed.as_bytes(), b"qos_key_set/v1/operator/ml-dsa-87")?;
		let signing = SigningKey::from_seed(&signing_seed);
		let public = VerifyingKey::from_signing_key(&signing)?;
		Ok(Self { signing, public })
	}

	/// The operator auth key.
	#[must_use]
	pub fn auth_key(&self) -> &VerifyingKey<OperatorKeyId> {
		&self.public
	}

	/// Sign `msg` for `domain`.
	///
	/// # Errors
	///
	/// Returns an error if signing fails.
	pub fn sign(
		&self,
		domain: SigningDomain<OperatorKeyId>,
		msg: &[u8],
	) -> Result<Signature, Error> {
		let input = signing_input(&self.public.id, domain, msg);
		Ok(Signature::new(
			&self.public.id,
			self.signing.sign(&input).map_err(|_| Error::Crypto)?,
		))
	}
}

redacted_debug!(EphemeralKeys);
#[cfg(feature = "client")]
redacted_debug!(OperatorKeys);
